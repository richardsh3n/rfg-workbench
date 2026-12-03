export function parseCsv(input) {
  const text = input.replace(/^\uFEFF/u, '');
  const rows = [];
  let row = [];
  let value = '';
  let mode = 'plain';

  function endField() {
    row.push(value);
    value = '';
    mode = 'plain';
  }

  for (let i = 0; i < text.length; i++) {
    const char = text[i];
    if (mode === 'quoted') {
      if (char === '"' && text[i + 1] === '"') {
        value += '"';
        i++;
      } else if (char === '"') mode = 'closed';
      else value += char;
      continue;
    }
    if (char === ',') endField();
    else if (char === '\n' || char === '\r') {
      if (char === '\r' && text[i + 1] === '\n') i++;
      endField();
      if (row.length !== 1 || row[0] !== '') rows.push(row);
      row = [];
    } else if (mode === 'closed') throw new Error('CSV 引号后的字段格式无效。');
    else if (char === '"') {
      if (value) throw new Error('CSV 引号位置无效。');
      mode = 'quoted';
    } else value += char;
  }
  if (mode === 'quoted') throw new Error('CSV 中有未关闭的引号。');
  if (value || row.length || mode === 'closed') {
    endField();
    rows.push(row);
  }
  return rows;
}

export function serializeCsv(rows) {
  return '\uFEFF' + rows.map((row) => row.map((cell) => {
    const value = String(cell ?? '');
    return /[",\r\n]/u.test(value) ? '"' + value.replaceAll('"', '""') + '"' : value;
  }).join(',')).join('\r\n');
}
