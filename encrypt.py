#!/usr/bin/env python3
"""Encrypt the private payload for the static site."""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import json
import mimetypes
import os
import secrets
import sys
from pathlib import Path
from typing import Any

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:  # pragma: no cover - shown to the user when dependency is missing.
    print(
        "Missing dependency: cryptography\n"
        "Install it with: python3 -m pip install -r requirements.txt",
        file=sys.stderr,
    )
    raise SystemExit(1)


ROOT = Path(__file__).resolve().parent
DEFAULT_INPUT = ROOT / "private" / "content.json"
DEFAULT_OUTPUT = ROOT / "src" / "encrypted-data.js"
DEFAULT_ASSETS_DIR = ROOT / "src" / "encrypted-assets"
DEFAULT_ITERATIONS = 310_000


def main() -> int:
    args = parse_args()
    password = read_password(args)

    if len(password) < 10:
        print("Use a password with at least 10 characters.", file=sys.stderr)
        return 1

    salt = secrets.token_bytes(16)
    key = derive_key(password, salt, args.iterations)
    payload = load_payload(args.input, args.assets_dir, key)
    encrypted = encrypt_payload(payload, key, salt, args.iterations)
    write_bundle(args.output, encrypted)

    print(f"Encrypted payload written to {args.output}")
    return 0


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Encrypt private data for GitHub Pages."
    )
    parser.add_argument(
        "-i",
        "--input",
        type=Path,
        default=DEFAULT_INPUT,
        help="Path to the private JSON file.",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help="Path to the generated encrypted JavaScript bundle.",
    )
    parser.add_argument(
        "--assets-dir",
        type=Path,
        default=DEFAULT_ASSETS_DIR,
        help="Path to generated encrypted asset bundles.",
    )
    parser.add_argument(
        "--iterations",
        type=int,
        default=DEFAULT_ITERATIONS,
        help="PBKDF2 iteration count.",
    )
    parser.add_argument(
        "--password-env",
        default=None,
        help="Read the password from this environment variable.",
    )
    parser.add_argument(
        "--password",
        default=None,
        help="Password value. Prefer the prompt or --password-env to avoid shell history.",
    )
    return parser.parse_args()


def read_password(args: argparse.Namespace) -> str:
    if args.password is not None:
        return args.password

    if args.password_env:
        value = os.environ.get(args.password_env)

        if not value:
            raise SystemExit(f"Environment variable {args.password_env} is empty or missing.")

        return value

    first = getpass.getpass("Password: ")
    second = getpass.getpass("Repeat password: ")

    if first != second:
        raise SystemExit("Passwords do not match.")

    return first


def load_payload(input_path: Path, assets_dir: Path, key: bytes) -> dict[str, Any]:
    with input_path.open("r", encoding="utf-8") as file:
        config = json.load(file)

    private_dir = input_path.parent
    assets_dir.mkdir(parents=True, exist_ok=True)
    clear_generated_assets(assets_dir)

    content = config.get("content", {})
    assets = []

    for index, item in enumerate(config.get("assets", []), start=1):
        assets.append(encrypt_asset(private_dir, assets_dir, item, index, key))

    next_asset_index = len(assets) + 1
    audio_config = content.get("audio")

    if isinstance(audio_config, dict) and audio_config.get("path"):
        audio_asset = encrypt_asset(
            private_dir,
            assets_dir,
            {
                "kind": "audio",
                "path": audio_config["path"],
                "mimeType": audio_config.get("mimeType"),
            },
            next_asset_index,
            key,
        )
        next_asset_index += 1
        content["audio"] = {
            key_name: value
            for key_name, value in audio_config.items()
            if key_name not in {"path"}
        }
        content["audio"].update(
            {
                "assetId": audio_asset["id"],
                "bundleUrl": audio_asset["bundleUrl"],
                "mimeType": audio_asset["mimeType"],
            }
        )

    header_image_config = content.get("headerImage")

    if isinstance(header_image_config, dict) and header_image_config.get("path"):
        header_image_asset = encrypt_asset(
            private_dir,
            assets_dir,
            {
                "kind": "image",
                "path": header_image_config["path"],
                "name": header_image_config.get("name"),
                "caption": header_image_config.get("caption"),
                "alt": header_image_config.get("alt"),
                "mimeType": header_image_config.get("mimeType"),
            },
            next_asset_index,
            key,
        )
        content["headerImage"] = {
            key_name: value
            for key_name, value in header_image_config.items()
            if key_name not in {"path"}
        }
        content["headerImage"].update(
            {
                "assetId": header_image_asset["id"],
                "name": header_image_asset["name"],
                "caption": header_image_asset["caption"],
                "alt": header_image_asset["alt"],
                "bundleUrl": header_image_asset["bundleUrl"],
                "mimeType": header_image_asset["mimeType"],
            }
        )

    return {
        "content": content,
        "assets": [asset for asset in assets if asset is not None],
    }


def encrypt_asset(
    private_dir: Path,
    assets_dir: Path,
    item: dict[str, Any],
    index: int,
    key: bytes,
) -> dict[str, str] | None:
    relative_path = item.get("path")

    if not relative_path:
        return None

    asset_path = (private_dir / relative_path).resolve()

    if private_dir.resolve() not in asset_path.parents:
        raise SystemExit(f"Asset path escapes private directory: {relative_path}")

    if not asset_path.exists():
        raise SystemExit(f"Asset not found: {asset_path}")

    mime_type = item.get("mimeType") or mimetypes.guess_type(asset_path.name)[0]
    kind = item.get("kind") or infer_kind(mime_type)

    if kind not in {"image", "audio"}:
        raise SystemExit(f"Unsupported asset type: {asset_path}")

    if kind == "image" and not mime_type.startswith("image/"):
        raise SystemExit(f"Image asset has invalid MIME type: {asset_path}")

    if kind == "audio" and mime_type not in {"audio/mpeg", "audio/mp3"}:
        raise SystemExit(f"Audio asset must be MP3: {asset_path}")

    asset_id = f"asset-{index:03d}"
    bundle_name = f"{asset_id}.json"
    bundle_path = assets_dir / bundle_name
    encrypted = encrypt_bytes(asset_path.read_bytes(), key)
    write_json(bundle_path, encrypted)

    return {
        "id": asset_id,
        "kind": kind,
        "name": item.get("name") or asset_path.name,
        "caption": item.get("caption") or item.get("name") or asset_path.name,
        "alt": item.get("alt") or item.get("caption") or item.get("name") or asset_path.name,
        "mimeType": mime_type,
        "bundleUrl": f"./encrypted-assets/{bundle_name}",
    }


def clear_generated_assets(assets_dir: Path) -> None:
    for path in assets_dir.glob("*.json"):
        path.unlink()


def infer_kind(mime_type: str | None) -> str | None:
    if not mime_type:
        return None

    if mime_type.startswith("image/"):
        return "image"

    if mime_type in {"audio/mpeg", "audio/mp3"}:
        return "audio"

    return None


def derive_key(password: str, salt: bytes, iterations: int) -> bytes:
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        iterations,
        dklen=32,
    )


def encrypt_payload(payload: dict[str, Any], key: bytes, salt: bytes, iterations: int) -> dict[str, Any]:
    plaintext = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    encrypted = encrypt_bytes(plaintext, key)

    return {
        "version": 1,
        "cipher": "AES-256-GCM",
        "kdf": {
            "name": "PBKDF2",
            "hash": "SHA-256",
            "iterations": iterations,
        },
        "salt": to_base64(salt),
        "iv": encrypted["iv"],
        "ciphertext": encrypted["ciphertext"],
    }


def encrypt_bytes(plaintext: bytes, key: bytes) -> dict[str, str | int]:
    iv = secrets.token_bytes(12)
    ciphertext = AESGCM(key).encrypt(iv, plaintext, None)
    return {
        "version": 1,
        "cipher": "AES-256-GCM",
        "iv": to_base64(iv),
        "ciphertext": to_base64(ciphertext),
    }


def write_bundle(output_path: Path, encrypted: dict[str, Any]) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    encoded = json.dumps(encrypted, ensure_ascii=True, indent=2)
    output_path.write_text(
        "window.ENCRYPTED_PAYLOAD = "
        + encoded
        + ";\n",
        encoding="utf-8",
    )


def write_json(output_path: Path, data: dict[str, Any]) -> None:
    output_path.write_text(
        json.dumps(data, ensure_ascii=True, indent=2) + "\n",
        encoding="utf-8",
    )


def to_base64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


if __name__ == "__main__":
    raise SystemExit(main())
