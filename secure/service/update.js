const SERVICE = "f12cc3d0-0000-4e6a-9c1a-2f6a1b6d1000";
const CHARACTERISTIC = (id) => "f12cc3d0-000" + id + "-4e6a-9c1a-2f6a1b6d1000";
const DEVICE_NAME = "Rulilka-Secure";
const HEADER_SIZE = 28;
const RECORD_SIZE = 160;
const TAG_SIZE = 16;
const DRIVE_NAMES = ["Руление", "Виртуальные передачи (бета)", "Руление + передачи (бета)"];
const MODE_NAMES = ["Взгляд назад", "Тормоз", "PowerUp", "Масслайк"];
const MIN_IMAGE = 32;
const MAX_IMAGE = 0x180000;
const WINDOW_BYTES = RECORD_SIZE * 10;
const STATUS_TIMEOUT = 12000;
const REBOOT_WAIT = 34000;
const decoder = new TextDecoder();
const encoder = new TextEncoder();
const RELEASE_VERSION = /^(0|[1-9]\d{0,4})-protected\.(0|[1-9]\d{0,4})-service\.(0|[1-9]\d{0,4})$/;
const NORMAL_VERSION = /^(0|[1-9]\d{0,4})-protected\.(0|[1-9]\d{0,4})$/;
const CERT_DOMAIN = encoder.encode("4FLEX Rulilka device cert v1");
const PROOF_DOMAIN = encoder.encode("4FLEX Rulilka device proof v1");
const ECDSA = { name: "ECDSA", namedCurve: "P-256" };
const SIGNATURE = { name: "ECDSA", hash: "SHA-256" };

const refusal = {
  1: "Рулилка сообщила о неполной передаче. Попробуйте установить обновление снова.",
  2: "Рулилка не смогла проверить прошивку. Запросите новый файл у 4FLEX.",
  3: "Рулилка не смогла записать обновление. Перезапустите её и попробуйте снова.",
  4: "Этот пакет не подходит для установленной прошивки. Запросите файл у 4FLEX.",
  5: "Рулилка не готова принять обновление. Подключите её заново.",
  6: "Рулилка не приняла этот файл. Повторите подключение и проверку обновления.",
};

class UpdateError extends Error {}
function displayVersion(version) { return version.replace(/-protected\.(\d+)/, ".$1"); }

function packetSize(imageSize) {
  return HEADER_SIZE + imageSize + Math.ceil(imageSize / RECORD_SIZE) * TAG_SIZE;
}

async function readPackage(file) {
  if (file.size < packetSize(MIN_IMAGE) || file.size > packetSize(MAX_IMAGE)) {
    throw new UpdateError("Некорректный файл сервисного обновления.");
  }
  const bytes = new Uint8Array(await file.arrayBuffer());
  const imageSize = new DataView(bytes.buffer).getUint32(8, true);
  if (decoder.decode(bytes.subarray(0, 8)) !== "RULKOTA1" ||
      imageSize < MIN_IMAGE || imageSize > MAX_IMAGE || bytes.length !== packetSize(imageSize)) {
    throw new UpdateError("Файл обновления повреждён или имеет другой формат.");
  }
  return { bytes, imageSize };
}

async function digest(bytes) {
  const hash = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(hash), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

async function findRelease(folderPath) {
  const folder = new URL(folderPath, location.href);
  const response = await fetch(new URL("latest.json", folder), { cache: "no-store", redirect: "error" });
  if (response.status === 404) return null;
  if (!response.ok) throw new UpdateError("Сайт обновлений временно недоступен. Попробуйте позже.");
  const { version, sha256, size } = await response.json();
  if (!RELEASE_VERSION.test(version) || !/^[0-9a-f]{64}$/.test(sha256) ||
      !Number.isSafeInteger(size) || size < packetSize(MIN_IMAGE) || size > packetSize(MAX_IMAGE)) {
    throw new UpdateError("Не удалось проверить сведения об обновлении. Попробуйте позже.");
  }
  return { version, sha256, size, url: new URL("rulilka-" + version + ".ota", folder) };
}

async function fetchRelease(release) {
  const response = await fetch(release.url, { cache: "no-store", redirect: "error" });
  if (!response.ok) throw new UpdateError("Не удалось скачать обновление. Попробуйте ещё раз.");
  const file = await response.blob();
  if (file.size !== release.size) throw new UpdateError("Размер файла обновления изменился. Попробуйте позже.");
  const selected = await readPackage(file);
  if (await digest(selected.bytes) !== release.sha256) {
    throw new UpdateError("Не удалось проверить скачанный пакет. Попробуйте позже.");
  }
  return selected;
}

function isNewer(offered, installed) {
  const next=RELEASE_VERSION.exec(offered);
  if (!next) return false;
  const current=RELEASE_VERSION.exec(installed)||NORMAL_VERSION.exec(installed);
  if (!current || Number(current[1])<29) return false;
  const a=[Number(next[1]),Number(next[2]),Number(next[3])];
  const b=[Number(current[1]),Number(current[2]),Number(current[3]||0)];
  for(let i=0;i<3;i++){ if(a[i]!==b[i])return a[i]>b[i]; }
  return false;
}

async function openDevice(device) {
  const gatt = await device.gatt.connect();
  let service;
  try {
    service = await gatt.getPrimaryService(SERVICE);
  } catch (error) {
    if (error.name === "NotFoundError") {
      throw new UpdateError("Не удалось подключить устройство. Откройте страницу по QR-коду из инструкции к вашей Рулилке.");
    }
    throw error;
  }
  const control = await service.getCharacteristic(CHARACTERISTIC(2));
  const data = await service.getCharacteristic(CHARACTERISTIC(3));
  const status = await service.getCharacteristic(CHARACTERISTIC(4));
  const versionChar = await service.getCharacteristic(CHARACTERISTIC(5));
  const version = decoder.decode(await versionChar.readValue()).trim();
  if (!/^[a-z0-9._-]{1,48}$/i.test(version)) {
    throw new UpdateError("Не удалось прочитать версию прошивки. Переподключите Рулилку.");
  }
  return { device, service, control, data, status, version };
}

let issuerKey = null;
async function loadIssuer() {
  if (issuerKey) return issuerKey;
  const response = await fetch(new URL("../issuer-key.hex", location.href), { redirect: "error" });
  if (!response.ok) throw new UpdateError("Не удалось загрузить ключ проверки. Откройте страницу позже.");
  const hex = (await response.text()).trim();
  if (!/^04[0-9a-f]{128}$/.test(hex)) throw new UpdateError("Открытый ключ сайта повреждён.");
  const key = Uint8Array.from(hex.match(/../g), (byte) => parseInt(byte, 16));
  issuerKey = await crypto.subtle.importKey("raw", key, ECDSA, false, ["verify"]);
  return issuerKey;
}

function signedMessage(domain, value) {
  const message = new Uint8Array(domain.length + value.length);
  message.set(domain);
  message.set(value, domain.length);
  return message;
}

async function attestDevice(candidate) {
  let identity;
  try {
    identity = await candidate.service.getCharacteristic(CHARACTERISTIC(7));
  } catch (error) {
    if (error.name === "NotFoundError") {
      throw new UpdateError("Сначала обновите Рулилку до актуальной версии на странице из инструкции, затем вернитесь сюда.");
    }
    throw error;
  }
  const certificate = await identity.readValue();
  const bytes = new Uint8Array(certificate.buffer, certificate.byteOffset, certificate.byteLength);
  const publicKey = bytes.subarray(0, 65);
  if (bytes.length !== 129 || publicKey[0] !== 4 ||
      !await crypto.subtle.verify(SIGNATURE, await loadIssuer(), bytes.subarray(65),
                                  signedMessage(CERT_DOMAIN, publicKey))) {
    throw new UpdateError("Сайт не смог подтвердить, что это оригинальная Рулилка.");
  }
  const key = await crypto.subtle.importKey("raw", publicKey, ECDSA, false, ["verify"]);
  const challenge = await candidate.service.getCharacteristic(CHARACTERISTIC(8));
  const proof = await candidate.service.getCharacteristic(CHARACTERISTIC(9));
  const nonce = crypto.getRandomValues(new Uint8Array(32));
  await challenge.writeValueWithResponse(nonce);
  const message = signedMessage(PROOF_DOMAIN, nonce);
  for (let attempt = 0; attempt < 3; attempt++) {
    const answer = await proof.readValue();
    if (answer.byteLength === 64 && await crypto.subtle.verify(SIGNATURE, key, answer, message)) {
      return digest(publicKey);
    }
    await delay(125);
  }
  throw new UpdateError("Устройство не подтвердило подлинность. Подключите оригинальную Рулилку.");
}

function updateStatus(link, signal, onProgress) {
  const events = new EventTarget();
  const state = { started: false, received: 0, complete: false, error: null };
  const wake = () => events.dispatchEvent(new Event("status"));
  const onDisconnect = () => {
    if (state.complete) return;
    state.error = new UpdateError("Связь прервалась. Подключите Рулилку и попробуйте снова.");
    wake();
  };
  const onStatus = (event) => {
    const value = event.target.value;
    if (!value?.byteLength) return;

    const type = value.getUint8(0);
    if (type === 1 && value.byteLength === 1) state.started = true;
    if (type === 1 && value.byteLength === 5) {
      state.received = Math.max(state.received, value.getUint32(1, true));
      onProgress(state.received);
    }
    if (type === 2 && value.byteLength === 1) state.complete = true;
    if (type === 3 && value.byteLength === 2) {
      state.error = new UpdateError(refusal[value.getUint8(1)] || "Рулилка остановила обновление.");
    }
    wake();
  };

  link.device.addEventListener("gattserverdisconnected", onDisconnect);
  link.status.addEventListener("characteristicvaluechanged", onStatus);
  signal.addEventListener("abort", wake);

  function check() {
    signal.throwIfAborted();
    if (state.error) throw state.error;
  }

  function waitFor(predicate) {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        cleanup();
        reject(new UpdateError("Рулилка перестала отвечать. Подключите её заново и повторите обновление."));
      }, STATUS_TIMEOUT);
      function cleanup() {
        clearTimeout(timer);
        events.removeEventListener("status", checkStatus);
      }
      function checkStatus() {
        try {
          check();
          if (!predicate(state)) return;
          cleanup();
          resolve();
        } catch (error) {
          cleanup();
          reject(error);
        }
      }
      events.addEventListener("status", checkStatus);
      checkStatus();
    });
  }

  function dispose() {
    link.status.removeEventListener("characteristicvaluechanged", onStatus);
    link.device.removeEventListener("gattserverdisconnected", onDisconnect);
    signal.removeEventListener("abort", wake);
  }

  return { check, waitFor, dispose };
}

async function sendUpdate(link, update, signal, onProgress, onCommit) {
  const { bytes, imageSize } = update;
  const ack = updateStatus(link, signal, (received) => onProgress(Math.min(imageSize, received)));
  const writeRecord = link.data.properties.writeWithoutResponse
    ? (record) => link.data.writeValueWithoutResponse(record)
    : (record) => link.data.writeValueWithResponse(record);
  let began = false;
  let committing = false;
  let accepted = false;

  try {
    await link.status.startNotifications();
    signal.throwIfAborted();

    const begin = new Uint8Array(1 + HEADER_SIZE);
    begin[0] = 1;
    begin.set(bytes.subarray(0, HEADER_SIZE), 1);
    began = true;
    await link.control.writeValueWithResponse(begin);
    await ack.waitFor((status) => status.started);

    let sent = 0;
    let cursor = HEADER_SIZE;
    while (sent < imageSize) {
      await ack.waitFor((status) => sent - status.received < WINDOW_BYTES);
      const count = Math.min(RECORD_SIZE, imageSize - sent);
      const end = cursor + count + TAG_SIZE;
      await writeRecord(bytes.subarray(cursor, end));
      ack.check();
      cursor = end;
      sent += count;
    }
    await ack.waitFor((status) => status.received === imageSize);

    onCommit();
    committing = true;
    await link.control.writeValueWithResponse(Uint8Array.of(2));
    await ack.waitFor((status) => status.complete);
    accepted = true;
  } finally {
    ack.dispose();
    if (link.device.gatt.connected && !accepted) {
      try {
        if (began && !committing) await link.control.writeValueWithResponse(Uint8Array.of(3));
        await link.status.stopNotifications();
      } catch {
        link.device.gatt.disconnect();
      }
    }
  }
}

const $ = (id) => document.getElementById(id);
const connectButton = $("connect");
const fileInput = $("file");
const installButton = $("install");
const cancelButton = $("cancel");
const modeButtons = [...document.querySelectorAll("[data-mode]")];
const modeStatus = $("mode-status");
const driveButtons = [...document.querySelectorAll("[data-drive]")];
const driveStatus = $("drive-status");
const wiring=$("confirm-wiring"), wiringLabel=$("wiring-label");
const pinLeft=$("pin-left"),pinRight=$("pin-right"),pinSave=$("pins-save"),pinStatus=$("pins-status");
const allowedPins=[18,19,21,22,23,26,27,32,33];
function validPins(a,b){return a!==b && allowedPins.includes(a)&&allowedPins.includes(b);}
function readPins(data){if(data.byteLength!==4)throw new UpdateError("Не удалось прочитать контакты.");const v=Array.from({length:4},(_,i)=>data.getUint8(i));if(!validPins(v[0],v[1])||!validPins(v[2],v[3]))throw new UpdateError("Некорректное назначение.");return {active:v.slice(0,2),saved:v.slice(2)};}
function describePins(){const p=link?.pins;pinStatus.textContent=p?"Активны: GPIO"+p.active[0]+" / GPIO"+p.active[1]+(p.active.some((v,i)=>v!==p.saved[i])?". После перезапуска: GPIO"+p.saved[0]+" / GPIO"+p.saved[1]+".":" ."):"Подключите Рулилку с сервисной прошивкой."; }
function syncPins(){const p=link?.pins, a=Number(pinLeft.value),b=Number(pinRight.value);pinLeft.disabled=pinRight.disabled=!p||Boolean(operation);pinSave.disabled=!p||Boolean(operation)||!validPins(a,b)||(a===p.saved[0]&&b===p.saved[1]);}
wiring.addEventListener("change",()=>sync());
pinLeft.addEventListener("change",syncPins);pinRight.addEventListener("change",syncPins);
pinSave.addEventListener("click",async()=>{const c=link,p=c?.pins,a=Number(pinLeft.value),b=Number(pinRight.value); if(!p||pinSave.disabled||!validPins(a,b))return;operation="pins";sync();try{await p.characteristic.writeValueWithResponse(Uint8Array.of(a,b));const v=readPins(await p.characteristic.readValue());c.pins={characteristic:p.characteristic,...v};if(v.saved[0]!==a||v.saved[1]!==b)throw new UpdateError("Выбор не подтверждён.");if(link===c)describePins();}catch{if(link===c)pinStatus.textContent="Не удалось подтвердить выбор. Переподключите Рулилку.";}finally{operation=null;sync();}});

const supported = window.isSecureContext && Boolean(navigator.bluetooth?.requestDevice);
const qrParams = new URLSearchParams(location.hash.slice(1));
const qrMode = false;
const manualMode = false;

let device = null;
let link = null;
let update = null;
let operation = null;
let transferAbort = null;
let fileLoading = false;
let pendingVersion = null;
let available = null;

function sync() {
  connectButton.disabled = !supported || Boolean(operation);
  connectButton.classList.toggle("primary", !link);
  connectButton.textContent = operation === "connect" ? "Подключаю…"
    : link ? "Отключить Рулилку" : pendingVersion ? "Проверить версию" : "Подключить по Bluetooth";
  fileInput.disabled = !supported || Boolean(operation) || !link || fileLoading;
  const ready = manualMode ? update : available && link && isNewer(available.version, link.version);
  const migration=Boolean(link && !RELEASE_VERSION.test(link.version));
  wiringLabel.hidden=!migration;wiring.disabled=Boolean(operation);
  installButton.disabled = !link || !ready || Boolean(operation) || fileLoading || (migration && !wiring.checked);
  syncPins();
  cancelButton.hidden = operation !== "transfer";
  cancelButton.disabled = Boolean(transferAbort?.signal.aborted);
  for (const button of driveButtons) {
    button.disabled = !link?.drive || Boolean(operation) || fileLoading;
    button.setAttribute("aria-pressed", String(link?.drive?.value === Number(button.dataset.drive)));
  }
  for (const button of modeButtons) {
    button.disabled = !link?.mode || Boolean(operation) || fileLoading;
    button.setAttribute("aria-pressed", String(link?.mode?.value === Number(button.dataset.mode)));
  }
}

function showModeStatus(text, tone = "") {
  modeStatus.textContent = text;
  modeStatus.dataset.tone = tone;
}

function showDriveStatus(text, tone = "") {
  driveStatus.textContent = text;
  driveStatus.dataset.tone = tone;
}
function supportsDrive(version) {
  const match = /^(\d+)-protected\./.exec(version);
  return Boolean(match && Number(match[1]) >= 30);
}
function describeDrive() {
  if (!link) showDriveStatus("Подключите Рулилку, чтобы проверить доступность режима.");
  else if (link.drive && DRIVE_NAMES[link.drive.value]) showDriveStatus("Текущий режим: " + DRIVE_NAMES[link.drive.value] + ".");
  else if (!supportsDrive(link.version)) showDriveStatus("Доступно после обновления до версии 4.2.");
  else showDriveStatus("Не удалось прочитать режим управления. Переподключите Рулилку.");
}
function driveValue(data) {
  const value = data.byteLength === 1 ? data.getUint8(0) : -1;
  if (!DRIVE_NAMES[value]) throw new UpdateError("Рулилка сообщила неизвестный режим управления.");
  return value;
}
function describeMode() {
  describeDrive();
  describePins();
  if (!link) {
    showModeStatus("Подключите Рулилку, чтобы выбрать действие.");
  } else if (link.mode) {
    showModeStatus("Текущий режим: " + MODE_NAMES[link.mode.value] + ".");
  } else {
    showModeStatus("Не удалось прочитать режим. Переподключите Рулилку.");
  }
}

function modeValue(data) {
  const value = data.byteLength === 1 ? data.getUint8(0) : -1;
  if (!MODE_NAMES[value]) throw new UpdateError("Рулилка сообщила неизвестный режим.");
  return value;
}

async function refreshMode(candidate) {
  try {
    const characteristic = await candidate.service.getCharacteristic(CHARACTERISTIC(6));
    const value = modeValue(await characteristic.readValue());
    candidate.mode = { characteristic, value };
  } catch {
    // Older firmware may lack the mode characteristic. Updates still work.
  }
  candidate.drive = null;
  if (supportsDrive(candidate.version)) {
    try {
      const characteristic = await candidate.service.getCharacteristic(CHARACTERISTIC("a"));
      const value = driveValue(await characteristic.readValue());
      if (characteristic.properties.write) candidate.drive = { characteristic, value };
    } catch { /* Older/missing characteristics do not affect updates. */ }
  }
  candidate.pins=null;
  if(RELEASE_VERSION.test(candidate.version)){
    try{const characteristic=await candidate.service.getCharacteristic(CHARACTERISTIC("b"));const v=readPins(await characteristic.readValue());if(characteristic.properties.write){candidate.pins={characteristic,...v};pinLeft.value=String(v.saved[0]);pinRight.value=String(v.saved[1]);}}catch{}
  }
  if (link === candidate) describeMode();
}

for (const button of driveButtons) {
  button.addEventListener("click", async () => {
    const candidate = link;
    const value = Number(button.dataset.drive);
    if (!candidate?.drive || button.disabled || value === candidate.drive.value) return;
    operation = "drive";
    showDriveStatus("Сохраняю режим…");
    sync();
    try {
      const { characteristic } = candidate.drive;
      await characteristic.writeValueWithResponse(Uint8Array.of(value));
      candidate.drive.value = driveValue(await characteristic.readValue());
      if (candidate.drive.value !== value) throw new UpdateError("Рулилка не подтвердила новый режим.");
      if (link === candidate) describeDrive();
    } catch {
      candidate.drive.value = null;
      if (link === candidate) showDriveStatus("Не удалось подтвердить режим. Выберите его ещё раз.", "error");
    } finally {
      operation = null;
      sync();
    }
  });
}
for (const button of modeButtons) {
  button.addEventListener("click", async () => {
    const candidate = link;
    const value = Number(button.dataset.mode);
    if (!candidate?.mode || button.disabled || value === candidate.mode.value) return;

    operation = "mode";
    showModeStatus("Сохраняю режим…");
    sync();
    try {
      const { characteristic } = candidate.mode;
      await characteristic.writeValueWithResponse(Uint8Array.of(value));
      candidate.mode.value = modeValue(await characteristic.readValue());
      if (candidate.mode.value !== value) throw new UpdateError("Рулилка не подтвердила новый режим.");
      if (link === candidate) describeMode();
    } catch {
      candidate.mode.value = null;
      if (link === candidate) showModeStatus("Не удалось подтвердить режим. Выберите его ещё раз.", "error");
    } finally {
      operation = null;
      sync();
    }
  });
}
function showStatus(text = "", tone = "") {
  const node = $("status");
  node.textContent = text;
  node.dataset.tone = tone;
  node.hidden = !text;
}
function progress(value) {
  $("progress").value = value;
  $("percent").textContent = value + "%";
}
function describeConnection() {
  $("connection").textContent = link
    ? "Текущая версия · " + displayVersion(link.version) + (link.identity ? " · Подлинность подтверждена" : "")
    : "Устройство не подключено";
}
function describeRelease() {
  if (!available) return;
  const state = $("qr-state");
  if (!link) {
    state.textContent = "Доступна версия " + displayVersion(available.version) + ". Подключите Рулилку по Bluetooth.";
  } else if (isNewer(available.version, link.version)) {
    state.textContent = "Доступна версия " + displayVersion(available.version) + ". Можно начинать установку.";
  } else {
    state.textContent = "Для установленной версии новых обновлений нет.";
  }
}
async function refreshDeviceRelease(candidate) {
  try {
    available = await findRelease("devices/" + candidate.identity + "/");
    if (link !== candidate) available = null;
    else if (!available) $("qr-state").textContent = "Новых обновлений для вашей Рулилки пока нет.";
  } catch {
    available = null;
    if (link === candidate) $("qr-state").textContent = "Сайт обновлений временно недоступен. Попробуйте позже.";
  }
}
function onDisconnected() {
  link = null;
  wiring.checked=false;
  describeMode();
  if (!qrMode && !manualMode) {
    available = null;
    $("qr-state").textContent = "Подключите Рулилку, чтобы проверить обновления.";
  }
  describeConnection();
  describeRelease();
  if (!operation && !pendingVersion) showStatus("Связь прервалась. Подключите Рулилку снова.", "error");
  sync();
}
function setDevice(next) {
  if (device === next) return;
  device?.removeEventListener("gattserverdisconnected", onDisconnected);
  device = next;
  device?.addEventListener("gattserverdisconnected", onDisconnected);
}
function showVersion() {
  describeConnection();
  describeRelease();
  if (pendingVersion?.id === link.device.id) {
    if (pendingVersion.expected && link.version !== pendingVersion.expected) {
      showStatus("Рулилка сообщает версию " + displayVersion(link.version) + ". Ожидалась " + displayVersion(pendingVersion.expected) + ". Попробуйте обновить её снова.", "error");
    } else if (link.version === pendingVersion.previous) {
      showStatus("Рулилка сообщает прежнюю версию " + displayVersion(link.version) + ". Если ожидали другую версию, свяжитесь с 4FLEX.");
    } else {
      showStatus("Обновление завершено. Установлена версия " + displayVersion(link.version) + ".", "success");
    }
    pendingVersion = null;
  }
}

const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
async function verifyAfterRestart(previousLink, expectedVersion) {
  const target = previousLink.device;
  pendingVersion = { id: target.id, previous: previousLink.version, expected: expectedVersion };
  operation = "reboot";
  showStatus("Файл принят. Рулилка перезагружается. Версия проверится примерно через 35 секунд.");
  sync();
  await delay(REBOOT_WAIT);

  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const resumed = await openDevice(target);
      if (previousLink.identity) {
        resumed.identity = await attestDevice(resumed);
        if (resumed.identity !== previousLink.identity) throw new UpdateError("После перезапуска подключилось другое устройство.");
      }
      link = resumed;
      await refreshMode(resumed);
      if (resumed.identity) await refreshDeviceRelease(resumed);
      if (link !== resumed) throw new UpdateError("Связь прервалась. Подключите Рулилку снова.");
      showVersion();
      return;
    } catch {
      if (target.gatt.connected) target.gatt.disconnect();
      await delay(1700);
    }
  }
  showStatus("Файл принят. Нажмите «Проверить версию», когда Рулилка включится.");
}

connectButton.addEventListener("click", async () => {
  if (link) {
    if (device?.gatt.connected) device.gatt.disconnect();
    setDevice(null);
    onDisconnected();
    showStatus();
    sync();
    return;
  }
  if (operation) return;

  operation = "connect";
  showStatus();
  sync();
  let chosen;
  try {
    chosen = await navigator.bluetooth.requestDevice({
      // Some adapters get the name in the scan response. Existing units always
      // advertise the Zwift service. Only the secure service is used to install.
      filters: [{ services: [SERVICE] }, { name: DEVICE_NAME }, { services: [0xfc82] }],
      optionalServices: [SERVICE],
    });
    const candidate = await openDevice(chosen);
    link = candidate;
    setDevice(chosen);
    if (!qrMode && !manualMode) {
      showStatus("Проверяю подлинность Рулилки…");
      candidate.identity = await attestDevice(candidate);
      if (link !== candidate) throw new UpdateError("Связь прервалась. Подключите Рулилку снова.");
      describeConnection();
      showStatus();
      await refreshDeviceRelease(candidate);
    }
    if (link !== candidate) throw new UpdateError("Связь прервалась. Подключите Рулилку снова.");
    await refreshMode(candidate);
    if (link !== candidate) throw new UpdateError("Связь прервалась. Подключите Рулилку снова.");
    showVersion();
  } catch (error) {
    if (link?.device === chosen) link = null;
    if (chosen?.gatt.connected) chosen.gatt.disconnect();
    describeConnection();
    describeMode();
    if (!chosen && error.name === "NotFoundError") {
      showStatus("Выберите свою Рулилку в списке устройств.");
    } else {
      showStatus(error instanceof UpdateError ? error.message
        : "Не удалось подключиться. Проверьте, свободен ли Bluetooth, и повторите попытку.", "error");
    }
  } finally {
    operation = null;
    sync();
  }
});

fileInput.addEventListener("change", async () => {
  const file = fileInput.files[0];
  const info = $("file-state");
  update = null;
  showStatus();
  $("transfer").hidden = true;
  info.dataset.tone = "";
  if (!file) {
    info.textContent = "Выберите файл .ota для вашей Рулилки.";
    sync();
    return;
  }

  fileLoading = true;
  info.textContent = "Проверяю формат файла…";
  sync();
  try {
    update = await readPackage(file);
    info.textContent = file.name + " · готов к передаче";
  } catch (error) {
    fileInput.value = "";
    info.dataset.tone = "error";
    info.textContent = error instanceof UpdateError ? error.message : "Браузер не смог открыть этот файл.";
  } finally {
    fileLoading = false;
    sync();
  }
});

installButton.addEventListener("click", async () => {
  if (!link || installButton.disabled || operation) return;
  const selectedLink = link;
  const release = manualMode ? null : available;
  let selectedUpdate = update;
  if (release) {
    operation = "download";
    showStatus("Скачиваю сервисное обновление…");
    sync();
    try {
      selectedUpdate = await fetchRelease(release);
      if (link !== selectedLink) throw new UpdateError("Связь прервалась. Подключите Рулилку снова.");
    } catch (error) {
      showStatus(error instanceof UpdateError ? error.message : "Не удалось скачать обновление. Попробуйте ещё раз.", "error");
      operation = null;
      sync();
      return;
    }
  }
  transferAbort = new AbortController();
  operation = "transfer";
  progress(0);
  $("transfer").hidden = false;
  showStatus("Передаю обновление. Держите Рулилку рядом и оставьте страницу открытой.");
  sync();

  try {
    await sendUpdate(selectedLink, selectedUpdate, transferAbort.signal,
      (received) => progress(Math.floor(100 * received / selectedUpdate.imageSize)),
      () => {
        operation = "commit";
        showStatus("Рулилка проверяет прошивку. Оставьте её включённой.");
        sync();
      });
    update = null;
    fileInput.value = "";
    $("file-state").textContent = "Файл передан на Рулилку.";
    await verifyAfterRestart(selectedLink, release?.version);
  } catch (error) {
    if (transferAbort.signal.aborted) {
      progress(0);
      $("transfer").hidden = true;
      showStatus("Передача отменена.", "");
    } else {
      showStatus(error instanceof UpdateError ? error.message
        : "Не удалось завершить передачу. Подключите Рулилку заново и повторите обновление.", "error");
    }
  } finally {
    transferAbort = null;
    operation = null;
    sync();
  }
});

cancelButton.addEventListener("click", () => {
  if (operation !== "transfer") return;
  transferAbort.abort();
  showStatus("Останавливаю передачу…");
  sync();
});

$("browser-warning").hidden = supported;
if (qrMode) {
  $("qr-section").hidden = false;
  $("file-section").hidden = true;
  $("intro").textContent = "Подключите Рулилку по Bluetooth и нажмите «Установить обновление». Страница сама скачает пакет по вашему QR-коду.";
  const code = qrParams.get("device");
  const state = $("qr-state");
  if (!/^[0-9a-f]{32}$/.test(code)) {
    state.textContent = "Ссылка неполная. Откройте QR-код, который был в комплекте с Рулилкой.";
  } else {
    digest(encoder.encode(code)).then((id) => findRelease("packages/" + id + "/")).then((release) => {
      available = release;
      if (available) describeRelease();
      else state.textContent = "Для этого QR-кода обновление пока недоступно.";
      sync();
    }).catch((error) => {
      state.textContent = error instanceof UpdateError ? error.message : "Не удалось проверить обновления. Откройте страницу позже.";
    });
  }
} else if (manualMode) {
  $("intro").textContent = "Подключите Рулилку и выберите персональный файл .ota от 4FLEX.";
  $("manual-link").hidden = true;
} else {
  $("qr-section").hidden = false;
  $("file-section").hidden = true;
  $("qr-state").textContent = "Подключите Рулилку, чтобы проверить обновления.";
}
sync();
