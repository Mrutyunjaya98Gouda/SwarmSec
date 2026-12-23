"use strict";

// Runs the relay for the network tests and writes down every frame that it sees.
//   node relay.cjs <bundled relay server> <certificate> <key> <frames file>

const fs = require("node:fs");

const [bundle, cert, key, frames] = process.argv.slice(2);
const { SwarmSecRelayServer } = require(bundle);
const relay = new SwarmSecRelayServer({
  tls: { cert: fs.readFileSync(cert), key: fs.readFileSync(key) },
  onRawFrame: (text) => fs.appendFileSync(frames, `${text}\n`),
});
relay.start(443, "0.0.0.0").catch((error) => {
  console.error(error);
  process.exit(1);
});
