// A small XML reader, for services whose API answers in XML. It turns a document into plain JSON:
//   <a><b>1</b><b>2</b><c x="y">t</c></a>   becomes   { a: { b: ["1", "2"], c: { "@x": "y", "#text": "t" } } }
// Elements with only text become strings. Namespaces prefixes are dropped. No entities beyond the standard five.

const ENTITIES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" };

function decode(text) {
  return text.replace(/&(#x[0-9a-fA-F]+|#[0-9]+|[a-z]+);/g, (whole, name) => {
    if (name.startsWith('#x')) return String.fromCodePoint(parseInt(name.slice(2), 16));
    if (name.startsWith('#')) return String.fromCodePoint(parseInt(name.slice(1), 10));
    return ENTITIES[name] ?? whole;
  });
}

const local = (name) => name.slice(name.indexOf(':') + 1);

export function looksLikeXml(text, contentType = '') {
  return /\bxml\b/i.test(contentType) || /^\s*<\?xml/.test(text);
}

/** @returns {object} the document as JSON, keyed by the root element's name */
export function parseXml(text) {
  const token = /<!\[CDATA\[([\s\S]*?)\]\]>|<!--[\s\S]*?-->|<\?[\s\S]*?\?>|<!DOCTYPE[^>]*>|<\/([^\s>]+)\s*>|<([^\s/>]+)((?:\s+[^\s=/>]+\s*=\s*(?:"[^"]*"|'[^']*'))*)\s*(\/?)>|([^<]+)/g;
  const root = { children: {}, text: '' };
  const stack = [root];
  const add = (parent, name, value) => {
    if (Object.hasOwn(parent.children, name)) {
      const existing = parent.children[name];
      if (Array.isArray(existing)) existing.push(value);
      else parent.children[name] = [existing, value];
    } else parent.children[name] = value;
  };
  const finish = (node) => {
    const keys = Object.keys(node.children);
    const textValue = node.text.trim();
    if (keys.length === 0) return textValue;
    if (textValue) node.children['#text'] = textValue;
    return node.children;
  };
  for (const match of text.matchAll(token)) {
    const [, cdata, closing, opening, attributes, selfClosing, chars] = match;
    const top = stack[stack.length - 1];
    if (cdata !== undefined) top.text += cdata;
    else if (chars !== undefined) top.text += decode(chars);
    else if (opening !== undefined) {
      const node = { name: local(opening), children: {}, text: '' };
      for (const attribute of (attributes ?? '').matchAll(/([^\s=]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g)) {
        if (attribute[1] === 'xmlns' || attribute[1].startsWith('xmlns:')) continue;
        node.children[`@${local(attribute[1])}`] = decode(attribute[2] ?? attribute[3]);
      }
      if (selfClosing) add(top, node.name, finish(node));
      else stack.push(node);
    } else if (closing !== undefined) {
      if (stack.length < 2 || stack[stack.length - 1].name !== local(closing)) throw new Error(`XML is not well formed near </${closing}>`);
      const node = stack.pop();
      add(stack[stack.length - 1], node.name, finish(node));
    }
  }
  if (stack.length !== 1) throw new Error('XML is not well formed: an element is left open');
  return root.children;
}
