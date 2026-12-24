import net from "node:net";

const REV_SOCKET = process.env.T3_REV_SOCKET || "/run/agent/t3-rev.sock";
const T3_HOST = process.env.T3_LOCAL_HOST || "127.0.0.1";
const T3_PORT = Number(process.env.T3_LOCAL_PORT || "3773");
const POOL_SIZE = 4;

let standbyCount = 0;
let reconnectTimer = null;

function scheduleRefill(delayMs = 200) {
  if (reconnectTimer) return;
  reconnectTimer = setTimeout(() => {
    reconnectTimer = null;
    refill();
  }, delayMs);
}

function openStandby() {
  standbyCount += 1;
  let promoted = false;
  let released = false;
  const release = () => {
    if (released) return;
    released = true;
    standbyCount = Math.max(0, standbyCount - 1);
    scheduleRefill(promoted ? 0 : 250);
  };

  const rev = net.connect(REV_SOCKET);

  rev.once("data", (firstChunk) => {
    promoted = true;
    release();
    if (!firstChunk || firstChunk.length === 0 || firstChunk[0] !== 0x01) {
      rev.destroy();
      return;
    }
    const rest = firstChunk.subarray(1);
    rev.pause();
    const local = net.connect({ host: T3_HOST, port: T3_PORT });
    const cleanup = () => {
      rev.destroy();
      local.destroy();
    };
    local.once("connect", () => {
      if (rest.length > 0) local.write(rest);
      rev.pipe(local);
      local.pipe(rev);
      rev.resume();
    });
    local.on("error", cleanup);
    rev.on("error", cleanup);
    local.on("close", () => rev.destroy());
    rev.on("close", () => local.destroy());
  });

  rev.once("error", () => {
    rev.destroy();
    release();
  });
  rev.once("close", () => {
    release();
  });
}

function refill() {
  while (standbyCount < POOL_SIZE) {
    openStandby();
  }
}

refill();
