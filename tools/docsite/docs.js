// On a small screen the list of pages starts closed.
const menu = document.querySelector('.menu');
const small = matchMedia('(max-width:860px)');
const fit = () => { menu.open = !small.matches; };
small.addEventListener('change', fit);
fit();
const here = menu.querySelector('[aria-current]');
if (!small.matches && here) menu.scrollTop = here.offsetTop - menu.clientHeight / 2;

for (const box of document.querySelectorAll('.cmd')) {
  const b = document.createElement('button');
  b.type = 'button';
  b.textContent = 'Copy';
  b.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(box.querySelector('code').textContent);
      b.textContent = 'Copied';
    } catch {
      b.textContent = 'Select it';
    }
    setTimeout(() => { b.textContent = 'Copy'; }, 1800);
  });
  box.append(b);
}
