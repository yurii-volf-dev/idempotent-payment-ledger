import { createLedgerServer } from "./server.js";

const { server, ledger, config } = createLedgerServer();

server.listen(config.port, config.host, () => {
  const audit = ledger.verifyAudit();
  console.log(
    JSON.stringify({
      event: "server_started",
      service: "idempotent-payment-ledger",
      url: `http://${config.host}:${config.port}`,
      persistentWal: audit.persistentWal,
      walRecords: audit.walRecords,
      auditValid: audit.valid,
    })
  );
});

for (const signal of ["SIGINT", "SIGTERM"] as const) {
  process.on(signal, () => {
    server.close(() => {
      process.exit(0);
    });
  });
}
