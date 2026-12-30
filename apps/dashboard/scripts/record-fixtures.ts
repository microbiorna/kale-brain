// Records what a real kaled sends, so that the unit tests check against its true output.
//   target/release/kaled run --demo --seed 7        (repository root, in another terminal)
//   bun run scripts/record-fixtures.ts http://127.0.0.1:5253
const base = process.argv[2] ?? "http://127.0.0.1:5253";
const out = `${new URL("..", import.meta.url).pathname}test/fixtures`;

const get = async (path: string) => (await fetch(`${base}/api${path}`)).json();
const started = await fetch(`${base}/api/scenarios/rf_jam_break_in?speed=6`, { method: "POST" });
if (started.status !== 202) throw new Error(`the scenario did not start: ${started.status}`);

let house = (await get("/snapshot")).data;
while (house.scenario?.phase !== "finished") {
  await Bun.sleep(500);
  house = (await get("/snapshot")).data;
}
// The tests need the shape of the timeline, not all of it.
house.events = house.events.slice(-60);
await Bun.write(`${out}/break-in.json`, `${JSON.stringify(house, null, 1)}\n`);

// The first checkpoint is entry 64.
const entries = await get("/ledger?from=0&limit=70");
await Bun.write(`${out}/ledger.json`, `${JSON.stringify({ public_key: house.ledger.public_key, entries }, null, 1)}\n`);
process.stdout.write(`${house.incidents.length} incidents, ${entries.length} ledger entries\n`);
