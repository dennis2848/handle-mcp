const search = document.querySelector('#search');
const choices = document.querySelector('#choices');
const selected = document.querySelector('#selected');
const ids = document.querySelector('#ids');
const picks = new Set(ids.value.split(',').filter(Boolean));
let stores = {};
function button(id, remove) {
  const b = document.createElement('button');
  b.type = 'button';
  b.className = 'option';
  b.textContent = (remove ? 'Fjern · ' : '+ ') + (stores[id] || 'Butik ' + id);
  b.onclick = () => {
    if (remove) picks.delete(id);
    else picks.add(id);
    ids.value = [...picks].join(',');
    render();
  };
  return b;
}
function render() {
  selected.replaceChildren(...[...picks].map(id => button(id, true)));
  const q = search.value.trim().toLowerCase();
  const matches = Object.keys(stores).filter(id => !picks.has(id) && stores[id].toLowerCase().includes(q));
  choices.replaceChildren(...(q ? matches.slice(0, 12).map(id => button(id, false)) : []));
  if (q && !matches.length) choices.textContent = 'Ingen resultater. Prøv et andet postnummer.';
}
search.oninput = render;
render();
fetch('/accounts/stores').then(r => {
  if (!r.ok) throw Error();
  return r.json();
}).then(data => { stores = data; search.disabled = false; render(); })
.catch(() => { choices.textContent = 'Butikslisten kunne ikke hentes. Prøv igen senere.'; });
