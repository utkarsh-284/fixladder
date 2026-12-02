// DELIBERATELY INSECURE. Part of fixladder's demo app. Never deploy or copy this code.
// Browser code for the notes page. Two planted flaws.

// PLANTED: xss-innerhtml. A note containing <script> runs in every reader's browser.
function showNote(element, noteText) {
  element.innerHTML = noteText;
}

// PLANTED: dangerous-eval-js. A note template is run as JavaScript.
function applyTemplate(template) {
  return eval(template);
}
