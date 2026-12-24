// Small deterministic, uncompressed ZIP writer for the three function files.
// No external zip program or package is needed in CloudShell.
import fs from 'node:fs';

const CRC_TABLE = Array.from({ length: 256 }, (_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});
function crc32(bytes) {
  let c = 0xffffffff;
  for (const byte of bytes) c = CRC_TABLE[(c ^ byte) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
function header(fields) {
  const b = Buffer.alloc(fields.length * 2);
  fields.forEach((value, index) => b.writeUInt16LE(value, index * 2));
  return b;
}
function long(...values) { const b = Buffer.alloc(values.length * 4); values.forEach((value, index) => b.writeUInt32LE(value, index * 4)); return b; }

export function writeFunctionZip(destination, entries) {
  const locals = [], central = [];
  let offset = 0;
  for (const entry of entries.sort((a, b) => a.name.localeCompare(b.name))) {
    if (!/^[a-z0-9.-]+$/.test(entry.name)) throw new Error('Unsafe function filename');
    const name = Buffer.from(entry.name), data = fs.readFileSync(entry.source), crc = crc32(data);
    const local = Buffer.concat([long(0x04034b50), header([20, 0x800, 0, 0, 0]), long(crc, data.length, data.length), header([name.length, 0]), name, data]);
    locals.push(local);
    central.push(Buffer.concat([long(0x02014b50), header([20, 20, 0x800, 0, 0, 0]), long(crc, data.length, data.length), header([name.length, 0, 0, 0, 0]), long(0, offset), name]));
    offset += local.length;
  }
  const directory = Buffer.concat(central), start = offset;
  const end = Buffer.concat([long(0x06054b50), header([0, 0, entries.length, entries.length]), long(directory.length, start), header([0])]);
  fs.writeFileSync(destination, Buffer.concat([...locals, directory, end]), { mode: 0o600 });
}
