'use strict';
const assert = require('assert');
const { padLeft, padRight } = require('./index');

assert.strictEqual(padLeft('7', 3, '0'), '007');
assert.strictEqual(padRight('ab', 4), 'ab  ');
assert.strictEqual(padLeft('long', 2), 'long');
console.log('ok');
