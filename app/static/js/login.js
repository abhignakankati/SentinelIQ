"use strict";
SentinelIQ.refreshIcons();
document.getElementById("theme").addEventListener("click",SentinelIQ.toggleTheme);
const login = document.getElementById("login");
if (login) {
  const reveal = document.getElementById("reveal");
  const password = document.getElementById("password");
  reveal?.addEventListener("click", () => {
    password.type = password.type === "password" ? "text" : "password";
    reveal.setAttribute("aria-label", password.type === "text" ? "Hide password" : "Show password");
    reveal.setAttribute("aria-pressed", String(password.type === "text"));
  });
  const submit = login.querySelector("[type=submit]");
  const original = [...submit.childNodes];
  login.addEventListener("submit", () => {
    submit.disabled = true;
    submit.textContent = login.dataset.busy + "...";
  });
  window.addEventListener("pageshow", event => {
    if (event.persisted) {
      submit.disabled = false;
      submit.replaceChildren(...original);
    }
  });
}
