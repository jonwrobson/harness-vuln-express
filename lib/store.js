const _ = require('lodash');

const state = {
  templates: {
    greeting: 'Hello, <%= name %>!'
  },
  ui: {
    theme: 'light'
  }
};

function update(patch) {
  _.merge(state, patch);
  return state;
}

function template(name) {
  return _.get(state, ['templates', name]);
}

function setting(path, fallback) {
  return _.get(state, path, fallback);
}

module.exports = { update, template, setting, state };
