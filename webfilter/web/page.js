// Shared by both pages. All checking happens in the service.
const $ = id => document.getElementById(id);
const advanced = Boolean($("sites"));
let data = null, received = 0;

function clock(seconds) {
  const h = Math.floor(seconds / 3600), m = Math.floor(seconds / 60) % 60;
  const s = String(seconds % 60).padStart(2, "0");
  return (h ? h + ":" + String(m).padStart(2, "0") : m) + ":" + s;
}
function setText(id, text) { if ($(id).textContent !== text) $(id).textContent = text; }
function draw() {
  if (!data) return;
  const age = (Date.now() - received) / 1000;
  const left = value => Math.max(0, Math.ceil(value - age));
  const all = left(data.remaining);
  setText("state", all ? "All sites are unlocked" : data.locked_text);
  const end = new Date(received + data.remaining * 1000);
  setText("detail", all
    ? clock(all) + " left, until " + end.toLocaleTimeString([], {hour: "numeric", minute: "2-digit"})
    : advanced ? "Change only the sites you choose." : "Enter a code to unlock everything for a while.");
  const lines = [...data.unblocked.map(s => [s, "unblocked"]), ...data.blocked.map(s => [s, "blocked"])]
    .filter(([s]) => left(s.remaining))
    .map(([s, word]) => s.name + " " + word + ", " + clock(left(s.remaining)) + " left");
  $("active").replaceChildren(...lines.map(text => Object.assign(document.createElement("li"), {textContent: text})));
  $("lock").disabled = !all && !data.unblocked.some(s => left(s.remaining));
}
function apply(next) {
  if (!data) {
    $("amount").value = next.default_minutes;
    if (advanced) $("sites").replaceChildren(...next.choices.map(name => {
      const label = document.createElement("label");
      const box = Object.assign(document.createElement("input"), {type: "checkbox", value: name});
      label.append(box, name);
      return label;
    }));
  }
  data = next;
  received = Date.now();
  $("limit").textContent = "Longest: " + data.max_text;
  draw();
}
async function refresh() {
  try { apply(await (await fetch("/status")).json()); }
  catch {
    received = 0;
    $("active").replaceChildren();
    setText("state", "The filter isn't running");
    setText("detail", "Websites won't load until it's back.");
  }
}
async function send(path, body) {
  $("message").textContent = "";
  try {
    const reply = await (await fetch(path, {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)})).json();
    if (reply.error) { $("message").textContent = reply.error; return false; }
    apply(reply);
    return true;
  } catch { $("message").textContent = "The filter didn't answer. Try again in a moment."; return false; }
}
$("amount").onfocus = () => $("for").checked = true;
$("unit").onchange = () => $("for").checked = true;
$("time").onfocus = () => $("until").checked = true;
$("form").onsubmit = async event => {
  event.preventDefault();
  const body = {code: $("code").value, action: "unlock"};
  if ($("until").checked) body.until = $("time").value;
  else body.minutes = Math.round(Number($("amount").value) * Number($("unit").value));
  if (advanced) {
    body.action = $("block").checked ? "block" : "unblock";
    body.sites = [...document.querySelectorAll("#sites input:checked")].map(box => box.value)
      .concat($("other").value.split(/[\s,]+/).filter(Boolean));
  }
  $("submit").disabled = true;
  if (await send("/unlock", body)) {
    $("code").value = "";
    if (advanced) { $("other").value = ""; document.querySelectorAll("#sites input").forEach(box => box.checked = false); }
  }
  $("submit").disabled = false;
};
$("lock").onclick = () => send("/lock", {});
refresh();
setInterval(refresh, 5000);
setInterval(() => { if (received) draw(); }, 1000);
