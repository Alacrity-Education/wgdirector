// WGDirector: progressive enhancement for the tunnel page (QR and copy popups).
// Everything works without JavaScript too: the QR link falls back to ?qr=1 and downloads are plain links.
(function () {
  "use strict";

  function openModal(dialog) {
    if (dialog.open) dialog.close();
    dialog.showModal();
  }

  function wireClose(dialog, onClose) {
    dialog.addEventListener("click", function (e) {
      if (e.target === dialog || e.target.closest("[data-close]")) {
        e.preventDefault();
        dialog.close();
      }
    });
    dialog.addEventListener("close", onClose);
  }

  function writeClipboard(text) {
    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard.writeText(text).then(function () { return true; }, function () { return false; });
    }
    return Promise.resolve(false);
  }

  function flashTip(button, text) {
    var original = button.getAttribute("data-tip");
    button.setAttribute("data-tip", text);
    button.classList.add("tip-show");
    clearTimeout(button._tipTimer);
    button._tipTimer = setTimeout(function () {
      button.setAttribute("data-tip", original);
      button.classList.remove("tip-show");
    }, 1600);
  }

  document.addEventListener("DOMContentLoaded", function () {
    // ---- QR popup: the image is only requested when the popup opens -----------------------
    var qr = document.getElementById("qr-dialog");
    if (qr) {
      var img = qr.querySelector("img");
      wireClose(qr, function () {
        img.removeAttribute("src");
        if (location.search.indexOf("qr=1") !== -1) history.replaceState(null, "", location.pathname);
      });
      document.querySelectorAll("[data-open-qr]").forEach(function (link) {
        link.addEventListener("click", function (e) {
          e.preventDefault();
          img.src = qr.getAttribute("data-base") + "/qr.png";
          openModal(qr);
        });
      });
      if (qr.hasAttribute("open")) openModal(qr); // arrived via ?qr=1: promote to a modal
    }

    // ---- copy popup ------------------------------------------------------------------------
    var copy = document.getElementById("copy-dialog");
    if (copy) {
      var head = copy.querySelector(".dialog-head");
      var title = copy.querySelector("#copy-title span");
      var file = copy.querySelector("[data-copy-file]");
      var area = copy.querySelector("textarea");
      var again = copy.querySelector("[data-copy-again]");
      wireClose(copy, function () { area.value = ""; });

      document.querySelectorAll("[data-copy-config]").forEach(function (button) {
        button.addEventListener("click", function () {
          var name = button.closest("li").querySelector(".dl-name code").textContent;
          button.disabled = true;
          fetch(button.getAttribute("data-src"), { credentials: "same-origin", cache: "no-store" })
            .then(function (r) {
              if (!r.ok) throw new Error("HTTP " + r.status);
              return r.text();
            })
            .then(function (text) {
              area.value = text;
              file.textContent = name;
              return writeClipboard(text);
            })
            .then(function (copied) {
              head.classList.toggle("is-ok", copied);
              title.textContent = copied ? "Configuration copied to clipboard" : "Copy the configuration below";
              openModal(copy);
              if (!copied) area.select();
            })
            .catch(function () {
              flashTip(button, "Could not load the configuration");
            })
            .finally(function () { button.disabled = false; });
        });
      });

      again.addEventListener("click", function () {
        writeClipboard(area.value).then(function (copied) {
          if (!copied) {
            area.select();
            copied = document.execCommand && document.execCommand("copy");
          }
          flashTip(again, copied ? "Copied" : "Press Ctrl+C");
        });
      });
    }
  });
})();
