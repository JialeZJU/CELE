







const chunks = [];
process.stdin.on("data", (d) => chunks.push(d));
process.stdin.on("end", () => {
  const { buildPoseidon } = require("/opt/axis_s2_image/zk/node_modules/circomlibjs");
  buildPoseidon().then((poseidon) => {
    const req = JSON.parse(chunks.join("") || "{}");
    const out = (req.items || []).map((it) => {
      const args = (it.inputs || []).map((v) =>
        typeof v === "string" ? BigInt(v.trim()) : BigInt(v)
      );
      return poseidon.F.toString(poseidon(args));
    });
    process.stdout.write(JSON.stringify({ out }));
  });
});
