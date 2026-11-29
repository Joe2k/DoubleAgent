'use strict';

function padLeft(str, width, ch = ' ') {
  str = String(str);
  return str.length >= width ? str : ch.repeat(width - str.length) + str;
}

function padRight(str, width, ch = ' ') {
  str = String(str);
  return str.length >= width ? str : str + ch.repeat(width - str.length);
}

module.exports = { padLeft, padRight };
