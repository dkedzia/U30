(function () {
  const encryptedPayload = window.ENCRYPTED_PAYLOAD;
  const form = document.querySelector("#unlock-form");
  const passwordInput = document.querySelector("#password");
  const status = document.querySelector("#unlock-status");
  const unlockPanel = document.querySelector("#unlock-panel");
  const contentRoot = document.querySelector("#content");
  const template = document.querySelector("#content-template");

  if (!form || !passwordInput || !status || !unlockPanel || !contentRoot || !template) {
    return;
  }

  if (!encryptedPayload || !encryptedPayload.ciphertext) {
    setStatus("Unavailable.", true);
    form.querySelector("button").disabled = true;
    return;
  }

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    setStatus("Checking...", false);
    setFormDisabled(true);

    try {
      const { payload, key } = await openPayload(passwordInput.value, encryptedPayload);
      renderContent(payload, key);
      passwordInput.value = "";
      unlockPanel.classList.add("hidden");
      contentRoot.classList.remove("hidden");
      setStatus("", false);
    } catch (error) {
      console.error(error);
      setStatus("Unable to continue. Check the key.", true);
      setFormDisabled(false);
      passwordInput.focus();
    }
  });

  async function openPayload(password, bundle) {
    const key = await deriveKey(password, bundle);
    const payload = JSON.parse(new TextDecoder().decode(await decryptBytes(bundle, key)));
    return { payload, key };
  }

  async function deriveKey(password, bundle) {
    const passwordKey = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(password),
      "PBKDF2",
      false,
      ["deriveKey"]
    );

    return crypto.subtle.deriveKey(
      {
        name: "PBKDF2",
        salt: base64ToBytes(bundle.salt),
        iterations: Number(bundle.kdf?.iterations || 300000),
        hash: bundle.kdf?.hash || "SHA-256",
      },
      passwordKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["decrypt"]
    );
  }

  async function decryptBytes(bundle, key) {
    return crypto.subtle.decrypt(
      { name: "AES-GCM", iv: base64ToBytes(bundle.iv) },
      key,
      base64ToBytes(bundle.ciphertext)
    );
  }

  function renderContent(payload, key) {
    const fragment = template.content.cloneNode(true);
    const content = payload.content || {};
    const sections = content.sections || {};

    if (content.pageTitle) {
      document.title = content.pageTitle;
    }

    setText(fragment, "[data-field='kicker']", content.kicker);
    setText(fragment, "[data-field='title']", content.title);
    setText(fragment, "[data-field='intro']", content.intro);
    setText(fragment, "[data-field='updates-title']", sections.updatesTitle);
    setText(fragment, "[data-field='directions-title']", sections.directionsTitle);
    setText(fragment, "[data-field='links-title']", sections.linksTitle);
    setText(fragment, "[data-field='faq-title']", sections.faqTitle);

    renderFacts(fragment.querySelector("[data-slot='facts']"), content.facts || []);
    renderUpdates(fragment.querySelector("[data-slot='updates']"), content.updates || []);
    renderDirections(fragment.querySelector("[data-slot='directions']"), content.directions || []);
    renderLinks(fragment.querySelector("[data-slot='links']"), content.links || []);
    renderEmbed(fragment.querySelector("[data-slot='embed']"), content.embed);
    renderFaq(fragment.querySelector("[data-slot='faq']"), content.faq || []);

    const headerImageContainer = fragment.querySelector("[data-slot='header-image']");
    const imageContainer = fragment.querySelector("[data-slot='images']");
    const audioPanel = fragment.querySelector("[data-slot='audio-panel']");

    contentRoot.replaceChildren(fragment);

    loadHeaderImage(headerImageContainer, content.headerImage, key);
    loadImages(imageContainer, payload.assets || [], key);
    loadAudio(audioPanel, content.audio, key);
  }

  function renderFacts(container, facts) {
    facts.forEach((fact) => {
      const item = document.createElement("div");
      item.className = "fact";
      item.append(createStrong(fact.label), document.createTextNode(fact.value || ""));
      container.append(item);
    });
  }

  function renderUpdates(container, updates) {
    updates.forEach((update) => {
      const card = document.createElement("article");
      card.className = "update-card";

      const title = document.createElement("h3");
      title.textContent = update.title || "";

      const text = document.createElement("p");
      text.textContent = update.text || "";

      card.append(title, text);
      container.append(card);
    });
  }

  function renderDirections(container, directions) {
    directions.forEach((direction) => {
      const step = document.createElement("article");
      step.className = "direction-step";
      step.append(createStrong(direction.title), createParagraph(direction.text));
      container.append(step);
    });
  }

  function renderLinks(container, links) {
    links.forEach((link) => {
      const url = safeUrl(link.url);

      if (!url) {
        return;
      }

      const anchor = document.createElement("a");
      anchor.className = "resource-link";
      anchor.href = url;
      anchor.target = "_blank";
      anchor.rel = "noopener noreferrer";
      anchor.textContent = link.label || "";
      container.append(anchor);
    });
  }

  function renderFaq(container, items) {
    items.forEach((item) => {
      const card = document.createElement("article");
      card.className = "faq-item";

      const question = document.createElement("h3");
      question.textContent = item.question || "";

      const answer = document.createElement("p");
      answer.textContent = item.answer || "";

      card.append(question, answer);
      container.append(card);
    });
  }

  function renderEmbed(container, embed) {
    const url = safeUrl(embed?.url);

    if (!url) {
      return;
    }

    const iframe = document.createElement("iframe");
    iframe.title = embed.title || "";
    iframe.loading = "lazy";
    iframe.referrerPolicy = "no-referrer-when-downgrade";
    iframe.src = url;

    container.append(iframe);
    container.classList.remove("hidden");
  }

  function loadHeaderImage(container, imageConfig, key) {
    if (!container || !imageConfig?.assetId) {
      return;
    }

    const asset = {
      id: imageConfig.assetId,
      bundleUrl: imageConfig.bundleUrl,
      mimeType: imageConfig.mimeType || "application/octet-stream",
    };

    loadAsset(asset, key)
      .then((blob) => {
        const image = document.createElement("img");
        image.alt = imageConfig.alt || imageConfig.caption || imageConfig.name || "";
        image.src = URL.createObjectURL(blob);

        container.append(image);
        container.classList.remove("hidden");
      })
      .catch((error) => console.error(error));
  }

  function loadImages(container, assets, key) {
    assets
      .filter((asset) => asset.kind === "image")
      .forEach((asset) => {
        loadAsset(asset, key)
          .then((blob) => {
            const figure = document.createElement("figure");
            figure.className = "image-card";

            const image = document.createElement("img");
            image.alt = asset.alt || asset.caption || asset.name || "";
            image.loading = "lazy";
            image.src = URL.createObjectURL(blob);

            const caption = document.createElement("figcaption");
            caption.textContent = asset.caption || asset.name || "";

            figure.append(image, caption);
            container.append(figure);
          })
          .catch((error) => console.error(error));
      });
  }

  function loadAudio(panel, audioConfig, key) {
    if (!panel || !audioConfig?.assetId) {
      return;
    }

    const button = panel.querySelector("[data-action='play-audio']");
    const statusElement = panel.querySelector("[data-field='audio-status']");
    button.textContent = audioConfig.playButton || "";
    setElementText(statusElement, audioConfig.loadingText);

    const asset = {
      id: audioConfig.assetId,
      bundleUrl: audioConfig.bundleUrl,
      mimeType: audioConfig.mimeType || "audio/mpeg",
    };

    loadAsset(asset, key)
      .then((blob) => {
        const audio = new Audio(URL.createObjectURL(blob));
        audio.loop = true;

        const play = () => {
          audio.play()
            .then(() => {
              panel.classList.add("hidden");
              setElementText(statusElement, "");
            })
            .catch(() => {
              panel.classList.remove("hidden");
              setElementText(statusElement, audioConfig.blockedText);
            });
        };

        button.addEventListener("click", play);
        play();
      })
      .catch((error) => {
        console.error(error);
        panel.classList.remove("hidden");
        setElementText(statusElement, audioConfig.errorText);
      });
  }

  async function loadAsset(asset, key) {
    if (!asset.bundleUrl) {
      throw new Error("Missing asset bundle.");
    }

    const response = await fetch(asset.bundleUrl);

    if (!response.ok) {
      throw new Error("Unable to load asset.");
    }

    const bundle = await response.json();
    const bytes = await decryptBytes(bundle, key);
    return new Blob([bytes], { type: asset.mimeType || "application/octet-stream" });
  }

  function safeUrl(value) {
    if (!value) {
      return null;
    }

    try {
      const url = new URL(value);
      return url.protocol === "https:" ? url.toString() : null;
    } catch {
      return null;
    }
  }

  function createStrong(text) {
    const strong = document.createElement("strong");
    strong.textContent = text || "";
    return strong;
  }

  function createParagraph(text) {
    const paragraph = document.createElement("p");
    paragraph.textContent = text || "";
    return paragraph;
  }

  function setText(root, selector, value) {
    setElementText(root.querySelector(selector), value);
  }

  function setElementText(element, value) {
    if (element) {
      element.textContent = value || "";
    }
  }

  function setStatus(message, isError) {
    status.textContent = message;
    status.classList.toggle("error", Boolean(isError));
  }

  function setFormDisabled(isDisabled) {
    form.querySelectorAll("input, button").forEach((element) => {
      element.disabled = isDisabled;
    });
  }

  function base64ToBytes(value) {
    const binary = atob(value);
    const bytes = new Uint8Array(binary.length);

    for (let index = 0; index < binary.length; index += 1) {
      bytes[index] = binary.charCodeAt(index);
    }

    return bytes;
  }
})();
