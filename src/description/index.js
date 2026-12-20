// Service descriptions: how a generic Authority operates a service through its existing API.
export { checkDescription } from './check.js';
export { describedService, grantName, GrantMismatch } from './service.js';
export { ProcedureError } from './run.js';
export { TemplateError, render } from './template.js';
export { signV4 } from './sigv4.js';
export { testDescription } from './acceptance.js';
export { checkRehearsal, rehearseDescription } from './rehearse.js';
export { review, reviewText } from './review.js';
export { DEFAULT_CATALOGUE, findInCatalogue, published, readCatalogue, readDescription } from './source.js';
