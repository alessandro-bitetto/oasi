#!/usr/bin/env node
// Writes catalogue/index.json from the descriptions in catalogue/. Each entry is read from the
// description itself: name, summary, documentation, and what its provenance says about having been
// tried. A description that does not pass the static check stops the run.

import { readdir, readFile, writeFile } from 'node:fs/promises';
import { checkDescription } from '../src/description/check.js';
import { VERSION } from '../src/messages.js';

const folder = new URL('../catalogue/', import.meta.url);

export async function catalogue() {
  const descriptions = [];
  for (const file of (await readdir(folder)).filter((name) => name.endsWith('.json') && name !== 'index.json').sort()) {
    const description = JSON.parse(await readFile(new URL(file, folder), 'utf8'));
    const { errors } = checkDescription(description);
    if (errors.length) throw new Error(`catalogue/${file} is not a valid description: ${errors[0]}`);
    const tried = description.provenance?.tried;
    descriptions.push({
      name: description.name,
      summary: description.summary,
      documentation: description.documentation,
      url: file,
      // The same URI for everyone only when it is not built from the owner's connection.
      service: description.service.includes('{') || description.service.startsWith('=') ? undefined : description.service,
      tried: tried ? { against: tried.against, on: tried.on, result: tried.result, observation: tried.observation } : undefined,
    });
  }
  descriptions.sort((a, b) => a.name.localeCompare(b.name, 'en'));
  return { oasi: VERSION, type: 'catalogue', name: 'OASI catalogue', descriptions };
}

if (process.argv[1] === new URL(import.meta.url).pathname) {
  const index = await catalogue();
  await writeFile(new URL('index.json', folder), `${JSON.stringify(index, null, 2)}\n`);
  console.log(`${index.descriptions.length} descriptions, ${index.descriptions.filter((entry) => entry.tried).length} tried against the service`);
}
