const CONTROL = "c8a160f0-0002-4e6a-9c1a-2f6a1b6d1000";
const DATA = "c8a160f0-0003-4e6a-9c1a-2f6a1b6d1000";
const STATUS = "c8a160f0-0004-4e6a-9c1a-2f6a1b6d1000";

const START = 1;
const END = 2;
const ABORT = 3;
const RECEIVING = 1;
const ACCEPTED = 2;
const ERROR = 3;
const WINDOW_BYTES = 4096;
const WAIT_MS = 15000;

const errors = {
  1: "Рулилка получила не весь файл.",
  2: "Рулилка не подтвердила контрольную сумму.",
  3: "Рулилка сообщила об ошибке записи.",
  4: "Рулилка не смогла начать обновление.",
  5: "Рулилка прервала приём файла.",
};

export const delay = ms => new Promise(resolve => setTimeout(resolve, ms));

export async function loadRelease() {
  const response = await fetch("./manifest.json", { cache: "no-store" });
  if (!response.ok) throw new Error("Список обновлений недоступен.");
  const release = await response.json();
  if (!/^\d+-service\.\d+$/.test(release.version) || !Number.isInteger(release.size) ||
      release.size < 1 || !/^[a-f0-9]{32}$/.test(release.md5) ||
      !/^[a-f0-9]{64}$/.test(release.sha256) || typeof release.url !== "string") {
    throw new Error("Список обновлений не прошёл проверку.");
  }
  return release;
}

export async function fetchFirmware(release) {
  const response = await fetch(release.url, { cache: "no-store" });
  if (!response.ok) throw new Error("Не удалось загрузить файл обновления.");
  const bytes = new Uint8Array(await response.arrayBuffer());
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  const sha256 = Array.from(digest, byte => byte.toString(16).padStart(2, "0")).join("");
  if (bytes.length !== release.size || sha256 !== release.sha256) {
    throw new Error("Файл обновления не прошёл проверку. Попробуйте позже.");
  }
  return bytes;
}

export async function transferFirmware(device, service, bytes, md5, onProgress) {
  const control = await service.getCharacteristic(CONTROL);
  const data = await service.getCharacteristic(DATA);
  const status = await service.getCharacteristic(STATUS);
  let state = null;
  let received = 0;
  let failure = null;
  let lastProgressAt = Date.now();
  let started = false;
  let ending = false;

  function onStatus(event) {
    const value = event.target.value;
    if (!value.byteLength) return;
    state = value.getUint8(0);
    if (state === RECEIVING && value.byteLength >= 5) {
      const confirmed = value.getUint32(1, true);
      if (confirmed > received) {
        received = confirmed;
        lastProgressAt = Date.now();
        onProgress(received);
      }
    } else if (state === ERROR) {
      const code = value.byteLength > 1 ? value.getUint8(1) : 0;
      failure = new Error(errors[code] || "Рулилка сообщила об ошибке обновления.");
    }
  }

  async function waitForProgress(done, message) {
    while (!done()) {
      if (failure) throw failure;
      if (!device.gatt.connected) throw new Error("Связь с Рулилкой прервалась.");
      if (Date.now() - lastProgressAt >= WAIT_MS) throw new Error(message);
      await delay(20);
    }
    if (failure) throw failure;
  }

  status.addEventListener("characteristicvaluechanged", onStatus);
  try {
    await status.startNotifications();
    const start = new Uint8Array(37);
    start[0] = START;
    new DataView(start.buffer).setUint32(1, bytes.length, true);
    start.set(new TextEncoder().encode(md5), 5);
    lastProgressAt = Date.now();
    started = true;
    await control.writeValueWithResponse(start);
    await waitForProgress(() => state === RECEIVING, "Рулилка не подтвердила начало обновления.");

    const fast = data.properties.writeWithoutResponse;
    let chunkSize = fast ? 500 : 200;
    let offset = 0;
    while (offset < bytes.length) {
      if (failure) throw failure;
      await waitForProgress(
        () => offset - received <= WINDOW_BYTES,
        "Рулилка перестала подтверждать приём данных."
      );
      const end = Math.min(offset + chunkSize, bytes.length);
      const chunk = bytes.subarray(offset, end);
      try {
        if (fast) {
          await data.writeValueWithoutResponse(chunk);
        } else {
          await data.writeValueWithResponse(chunk);
        }
      } catch (error) {
        // Older Bluetooth adapters may reject the initial packet size.
        if (offset !== 0 || !device.gatt.connected || chunkSize <= 20 || failure) throw error;
        chunkSize = Math.max(20, Math.floor(chunkSize / 2));
        continue;
      }
      offset = end;
    }

    await waitForProgress(
      () => received === bytes.length,
      "Рулилка не подтвердила приём всей прошивки."
    );

    ending = true;
    try {
      await control.writeValueWithResponse(Uint8Array.of(END));
    } catch (error) {
      if (device.gatt.connected) throw error;
    }
    lastProgressAt = Date.now();
    await waitForProgress(
      () => state === ACCEPTED || !device.gatt.connected,
      "Рулилка не подтвердила завершение записи."
    );
  } catch (error) {
    if (started && !ending && device.gatt.connected) {
      await control.writeValueWithResponse(Uint8Array.of(ABORT)).catch(() => {});
    }
    throw error;
  } finally {
    status.removeEventListener("characteristicvaluechanged", onStatus);
    if (!ending && device.gatt.connected) await status.stopNotifications().catch(() => {});
  }
}
