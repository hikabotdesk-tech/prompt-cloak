#!/usr/bin/env node
// Bundle the whole app into one offline HTML file protected by SHA-256 CSP hashes.
//   node scripts/build-portable.mjs           write promptcloak-offline.html
//   node scripts/build-portable.mjs --check   fail if the committed file is stale
//
// Zero dependencies. The module rewriter supports exactly the import/export forms this code base
// uses and throws on anything else, so it can never silently drop a statement.

import { createHash } from 'node:crypto';
import { readFile, readdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

export const OUTPUT_NAME = 'promptcloak-offline.html';
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const MODULE_DIRS = ['src/core', 'src/ui'];
const ENTRY = 'src/ui/app.js';

const readText = async (root, relative) =>
  (await readFile(path.join(root, relative), 'utf8')).replace(/^﻿/, '').replace(/\r\n?/g, '\n');

export const sha256 = (content) => `'sha256-${createHash('sha256').update(content, 'utf8').digest('base64')}'`;

function resolveSpecifier(from, specifier) {
  if (!specifier.startsWith('./') && !specifier.startsWith('../')) {
    throw new Error(`${from}: only relative imports can be bundled, got "${specifier}"`);
  }
  return path.posix.normalize(path.posix.join(path.posix.dirname(from), specifier));
}

function parseBindings(list) {
  return list.split(',').map((part) => part.trim()).filter(Boolean).map((part) => {
    const match = /^([A-Za-z_$][\w$]*)(?:\s+as\s+([A-Za-z_$][\w$]*))?$/.exec(part);
    if (!match) throw new Error(`unsupported binding "${part}"`);
    return { name: match[1], alias: match[2] ?? match[1] };
  });
}

// Words after which a "/" starts a regular expression rather than a division.
const REGEX_PREFIX_WORDS = new Set([
  'return', 'typeof', 'case', 'delete', 'void', 'in', 'of', 'new', 'instanceof', 'yield', 'await',
  'throw', 'else', 'do'
]);

/**
 * True when the `const` statement that continues at `from` declares another name after a comma.
 * Only commas outside brackets, strings, templates, regular expressions and comments count.
 */
function hasSecondDeclarator(code, from) {
  const stack = []; // open brackets; '${' marks a template substitution
  let previous = ''; // last significant punctuator or word
  let inTemplate = false;
  for (let i = from; i < code.length; i += 1) {
    const char = code[i];
    if (inTemplate) {
      if (char === '\\') {
        i += 1;
      } else if (char === '`') {
        inTemplate = false;
        previous = 'value';
      } else if (char === '$' && code[i + 1] === '{') {
        stack.push('${');
        inTemplate = false;
        previous = '{';
        i += 1;
      }
    } else if (/\s/.test(char)) {
      continue;
    } else if (char === '/' && code[i + 1] === '/') {
      const end = code.indexOf('\n', i);
      if (end < 0) return false;
      i = end;
    } else if (char === '/' && code[i + 1] === '*') {
      const end = code.indexOf('*/', i + 2);
      if (end < 0) return false;
      i = end + 1;
    } else if (char === '"' || char === "'") {
      for (i += 1; i < code.length && code[i] !== char; i += 1) if (code[i] === '\\') i += 1;
      previous = 'value';
    } else if (char === '`') {
      inTemplate = true;
    } else if (char === '/' && (/^[(,=:[!&|?{};+\-*%<>~^/]?$/.test(previous) || REGEX_PREFIX_WORDS.has(previous))) {
      let inClass = false;
      for (i += 1; i < code.length && (inClass || code[i] !== '/'); i += 1) {
        if (code[i] === '\\') i += 1;
        else if (code[i] === '[') inClass = true;
        else if (code[i] === ']') inClass = false;
      }
      previous = 'value';
    } else if (/[\w$]/.test(char)) {
      const word = /[\w$]+/y;
      word.lastIndex = i;
      previous = word.exec(code)[0];
      i += previous.length - 1;
    } else {
      if (char === '(' || char === '[' || char === '{') {
        stack.push(char);
      } else if (char === ')' || char === ']' || char === '}') {
        if (!stack.length) return false;
        inTemplate = stack.pop() === '${';
      } else if (!stack.length) {
        if (char === ';') return false;
        if (char === ',') return true;
      }
      previous = char;
    }
  }
  return false;
}

/** Rewrite one ES module into an isolated function body. */
export function transformModule(id, source) {
  const dependencies = [];
  const exported = []; // [exportName, expression]
  const use = (specifier) => {
    const target = resolveSpecifier(id, specifier);
    dependencies.push(target);
    return `__modules[${JSON.stringify(target)}]`;
  };

  let code = source.replace(
    /^import\s+\{([^}]*)\}\s+from\s+(['"])([^'"\n]+)\2;?[ \t]*$/gm,
    (_, list, quote, specifier) => {
      const names = parseBindings(list)
        .map(({ name, alias }) => (name === alias ? name : `${name}: ${alias}`));
      return `const { ${names.join(', ')} } = ${use(specifier)};`;
    });
  code = code.replace(
    /^import\s+\*\s+as\s+([A-Za-z_$][\w$]*)\s+from\s+(['"])([^'"\n]+)\2;?[ \t]*$/gm,
    (_, name, quote, specifier) => `const ${name} = ${use(specifier)};`);
  code = code.replace(
    /^export\s+\{([^}]*)\}\s*from\s*(['"])([^'"\n]+)\2;?[ \t]*$/gm,
    (_, list, quote, specifier) => {
      const from = use(specifier);
      for (const { name, alias } of parseBindings(list)) exported.push([alias, `${from}.${name}`]);
      return '';
    });
  code = code.replace(/^export\s+\{([^}]*)\};?[ \t]*$/gm, (_, list) => {
    for (const { name, alias } of parseBindings(list)) exported.push([alias, name]);
    return '';
  });
  code = code.replace(
    /^export\s+(const|class|function\*?|async\s+function\*?)(\s+)([A-Za-z_$][\w$]*)/gm,
    (match, keyword, space, name, offset, whole) => {
      // Only the first name would be exported, so the rest would be dropped silently.
      if (keyword === 'const' && hasSecondDeclarator(whole, offset + match.length)) {
        throw new Error(`${id}: unsupported module syntax: several declarations in "export const ${name}, …" `
          + "(export one name per statement and end it with ';')");
      }
      exported.push([name, name]);
      return `${keyword}${space}${name}`;
    });

  const leftover = /^[ \t]*(?:import|export)(?![\w$])[^\n]*/m.exec(code);
  if (leftover) throw new Error(`${id}: unsupported module syntax: ${leftover[0].trim()}`);
  if (/(?<![\w$.])import\s*\(/.test(code)) throw new Error(`${id}: dynamic import cannot be bundled`);

  const members = exported.map(([name, expression]) => (name === expression ? name : `${name}: ${expression}`));
  const body = [
    `// ── ${id}`,
    `__modules[${JSON.stringify(id)}] = (() => {`,
    code.trim(),
    `return Object.freeze({ ${members.join(', ')} });`,
    '})();'
  ].join('\n');
  return { dependencies, body };
}

async function listModules(root) {
  const ids = [];
  for (const directory of MODULE_DIRS) {
    for (const name of await readdir(path.join(root, directory))) {
      if (name.endsWith('.js')) ids.push(`${directory}/${name}`);
    }
  }
  return ids.sort();
}

export async function bundleScripts(root = ROOT) {
  const ids = await listModules(root);
  if (!ids.includes(ENTRY)) throw new Error(`missing entry module ${ENTRY}`);
  const modules = new Map();
  for (const id of ids) modules.set(id, transformModule(id, await readText(root, id)));

  const ordered = [];
  const state = new Map();
  const visit = (id, from) => {
    if (state.get(id) === 'done') return;
    if (state.get(id) === 'visiting') throw new Error(`import cycle at ${id}`);
    const module = modules.get(id);
    if (!module) throw new Error(`${from}: cannot resolve ${id}`);
    state.set(id, 'visiting');
    for (const dependency of module.dependencies) visit(dependency, id);
    state.set(id, 'done');
    ordered.push(module.body);
  };
  // The entry module has side effects (it boots the app), so it is emitted last.
  for (const id of ids) if (id !== ENTRY) visit(id, id);
  visit(ENTRY, ENTRY);

  const script = [
    '',
    '(() => {',
    "'use strict';",
    'const __modules = Object.create(null);',
    ...ordered,
    '})();',
    ''
  ].join('\n').replace(/<\/(script)/gi, '<\\/$1');
  if (script.includes('<!--')) throw new Error('"<!--" inside a script would change how HTML parses it');
  new vm.Script(script, { filename: 'portable-bundle.js' }); // syntax check only; never executed
  return script;
}

function replaceOnce(html, pattern, replacement, what) {
  let hits = 0;
  // A function replacement keeps "$&"-like sequences inside the code literal.
  const result = html.replace(pattern, () => {
    hits += 1;
    return replacement;
  });
  if (hits !== 1) throw new Error(`index.html: expected exactly one ${what}, found ${hits}`);
  return result;
}

export async function buildPortable(root = ROOT) {
  let html = await readText(root, 'index.html');
  const css = `\n${await readText(root, 'src/ui/style.css')}`;
  if (/<\/style/i.test(css)) throw new Error('style.css must not contain a closing style tag');
  if (/@import|url\(\s*['"]?(?!data:)[a-z]+:/i.test(css)) throw new Error('style.css must not load anything');
  const script = await bundleScripts(root);
  const icon = `data:image/svg+xml;base64,${Buffer.from(await readText(root, 'favicon.svg'), 'utf8').toString('base64')}`;

  const policy = [
    "default-src 'none'",
    `script-src ${sha256(script)}`,
    `style-src ${sha256(css)}`,
    'img-src data: blob:',
    "connect-src 'none'",
    "font-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'none'"
  ].join('; ');

  // Social cards and the canonical URL mean nothing in a local file.
  html = html
    .replace(/^[ \t]*<meta (?:property="og:|name="twitter:)[^>]*>\n/gm, '')
    .replace(/^[ \t]*<link rel="canonical"[^>]*>\n/gm, '');
  html = replaceOnce(html, /<meta http-equiv="Content-Security-Policy" content="[^"]*">/g,
    `<meta http-equiv="Content-Security-Policy" content="${policy}">`, 'CSP meta tag');
  html = replaceOnce(html, /<link rel="icon" href="favicon\.svg" type="image\/svg\+xml">/g,
    `<link rel="icon" href="${icon}" type="image/svg+xml">`, 'favicon link');
  html = html.replace(/src="favicon\.svg"/g, () => `src="${icon}"`);
  html = replaceOnce(html, /<link rel="stylesheet" href="src\/ui\/style\.css">/g,
    `<style>${css}</style>`, 'stylesheet link');
  html = replaceOnce(html, /[ \t]*<script type="module" src="src\/ui\/app\.js"><\/script>\n/g, '', 'module script');
  const end = html.lastIndexOf('</body>');
  if (end < 0) throw new Error('index.html: missing </body>');
  return `${html.slice(0, end)}<script>${script}</script>\n${html.slice(end)}`;
}

async function main(argv) {
  const target = path.join(ROOT, OUTPUT_NAME);
  const output = await buildPortable(ROOT);
  if (argv.includes('--check')) {
    let existing = null;
    try {
      existing = await readText(ROOT, OUTPUT_NAME);
    } catch {
      existing = null;
    }
    if (existing !== output) {
      console.error(`${OUTPUT_NAME} is ${existing === null ? 'missing' : 'stale'}. Run: node scripts/build-portable.mjs`);
      process.exitCode = 1;
      return;
    }
    console.log(`${OUTPUT_NAME} is up to date.`);
    return;
  }
  await writeFile(target, output, 'utf8');
  console.log(`Wrote ${OUTPUT_NAME} (${(Buffer.byteLength(output) / 1024).toFixed(1)} KiB)`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await main(process.argv.slice(2));
}
