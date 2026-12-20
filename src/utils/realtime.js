const { EventEmitter } = require('events');
const events = new EventEmitter();
events.setMaxListeners(1000);

function emitDbChange(type, payload = {}) {
  events.emit('change', { type, payload, at: Date.now() });
}

function subscribe(listener) {
  events.on('change', listener);
  return () => events.off('change', listener);
}

module.exports = { events, emitDbChange, subscribe };
