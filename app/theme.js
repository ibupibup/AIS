const themeKey = 'certdesk-theme';
function setTheme(dark) {
  document.documentElement.dataset.theme = dark ? 'dark' : 'light';
  const control = document.getElementById('theme');
  if (control) {
    control.textContent = dark ? '☀ Светлая тема' : '◐ Тёмная тема';
    control.setAttribute('aria-pressed', String(dark));
  }
}
let dark = window.matchMedia('(prefers-color-scheme: dark)').matches;
try { dark = (localStorage.getItem(themeKey) || (dark ? 'dark' : 'light')) === 'dark'; } catch {}
setTheme(dark);
document.addEventListener('DOMContentLoaded', () => {
  setTheme(dark);
  document.getElementById('theme').addEventListener('click', () => {
    dark = !dark;
    setTheme(dark);
    try { localStorage.setItem(themeKey, dark ? 'dark' : 'light'); } catch {}
  });
});
