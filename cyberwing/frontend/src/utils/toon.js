export function toonEncode(obj) {
  if (obj === undefined) return undefined;
  if (obj === null) return null;
  return JSON.stringify(obj);
}

export function toonDecode(str) {
  if (!str) return str;
  if (typeof str !== 'string') return str;
  
  if (str.startsWith("T:")) {
    // Parse TOON stream object: T:type|S:step|C:content
    const parts = str.split(/(?<!\\)\|/);
    const obj = {};
    for (const part of parts) {
      if (part.startsWith("T:")) obj.type = part.substring(2);
      else if (part.startsWith("S:")) {
        const stepVal = part.substring(2);
        obj.step = stepVal ? parseInt(stepVal, 10) : 0;
      }
      else if (part.startsWith("C:")) {
        obj.content = part.substring(2).replace(/\\\|/g, "|").replace(/\\n/g, "\n");
      }
    }
    return obj;
  }
  
  try {
    return JSON.parse(str);
  } catch (e) {
    return str;
  }
}
