// Small shared helpers for the CardShare Manager console.

var HELPER_URL = '/functions/ajaxhelper';

function ifempty(value) {
  if (value !== '' && value !== undefined && value !== null) {
    return value;
  }
  return ' ';
}

function toast(message, kind) {
  var el = document.createElement('div');
  el.className = 'toast' + (kind === 'error' ? ' err' : '');
  el.textContent = message;
  document.body.appendChild(el);
  setTimeout(function () { el.remove(); }, 3200);
}

function onlynumbers(e) {
  var keyCode = window.event ? window.event.keyCode : e.which;
  if (keyCode > 31 && (keyCode < 48 || keyCode > 57)) {
    return false;
  }
  return true;
}

function postHelper(body, callback) {
  fetch(HELPER_URL, {
    method: 'post',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: body,
    cache: 'no-store'
  }).then(function (r) { return r.text(); })
    .then(function (response) { callback(response); });
}
