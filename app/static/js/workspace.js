"use strict";
SentinelIQ.refreshIcons();
document.getElementById("theme").addEventListener("click", SentinelIQ.toggleTheme);

const rail = document.getElementById("rail");
const shade = document.getElementById("shade");
const menu = document.getElementById("openNav");
function navigation(open) {
  rail.classList.toggle("open", open);
  document.getElementById("workspace").inert = open;
  menu.setAttribute("aria-expanded", String(open));
  shade.hidden = !open;
  if (open) document.getElementById("closeNav").focus();
  else if (menu.offsetWidth) menu.focus();
}
menu.addEventListener("click", () => navigation(true));
shade.addEventListener("click", () => navigation(false));
document.getElementById("closeNav").addEventListener("click", () => navigation(false));
document.addEventListener("keydown", event => {
  if (event.key === "Escape" && !shade.hidden) navigation(false);
});
matchMedia("(max-width:1160px)").addEventListener("change", () => navigation(false));
