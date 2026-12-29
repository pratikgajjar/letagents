// This function is bundled into web/la.mjs by wasm/build.sh.
export async function instantiateCore(wasm) {
  let api;
  const { instance } = await WebAssembly.instantiate(wasm, {
    letagents: {
      unix_time_ms: Date.now,
      random_fill(ptr, len) {
        const dest = new Uint8Array(api.memory.buffer, ptr, len);
        for (let i = 0; i < len; i += 65_536) {
          globalThis.crypto.getRandomValues(dest.subarray(i, i + 65_536));
        }
      },
    },
  });
  api = instance.exports;
  const encoder = new TextEncoder(), decoder = new TextDecoder();
  return function call(op, fields = {}, bytes = new Uint8Array()) {
    const request = encoder.encode(JSON.stringify({ ...fields, op }));
    const input = api.la_alloc(request.length), payload = api.la_alloc(bytes.length);
    try {
      new Uint8Array(api.memory.buffer, input, request.length).set(request);
      new Uint8Array(api.memory.buffer, payload, bytes.length).set(bytes);
      const packed = api.la_call(input, request.length, payload, bytes.length);
      const ptr = Number(packed & 0xffffffffn), len = Number(packed >> 32n);
      try {
        const result = new Uint8Array(api.memory.buffer, ptr, len);
        const value = result.subarray(1);
        if (result[0] === 1) return value.slice();
        const text = decoder.decode(value);
        if (result[0] === 0) return JSON.parse(text);
        throw new Error(text);
      } finally {
        api.la_free(ptr, len);
      }
    } finally {
      request.fill(0);
      api.la_free(input, request.length);
      api.la_free(payload, bytes.length);
    }
  };
}
