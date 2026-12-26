// Refuse a different target or a chip whose legacy serial programming path is not available.
// This is read-only checking of the chip before any flash write: no fuses are programmed.
// ESP32 eFuse block 0 RDATA0/RDATA6 bit locations from Espressif ESP-IDF soc/esp32/efuse_reg.h.
export function assertCompatible(chip, word0, word6) {
  if (chip !== 'ESP32') throw new Error('Подключённое устройство не подходит для этой прошивки.');
  if (!Number.isInteger(word0) || !Number.isInteger(word6)) throw new Error('Не удалось определить совместимость устройства.');
  // Refuse nonzero configuration (including already-disabled encryption on an altered board) rather than force writing.
  if (((word0 >>> 20) & 0x7f) !== 0 || (word0 & (1 << 27)) !== 0 || (word6 & 0x3b0) !== 0) {
    throw new Error('Не удалось безопасно установить эту прошивку на подключённое устройство. Обратитесь к продавцу.');
  }
}
export const images = [
  {name:'bootloader.bin',address:0x1000},
  {name:'partitions.bin',address:0x8000},
  {name:'boot_app0.bin',address:0xe000},
  {name:'app.bin',address:0x10000}
];
export async function flashLegacy(loader, loadImages, onUpdate) {
  await loader.detectChip();
  if (loader.secureDownloadMode || loader.chip?.CHIP_NAME !== 'ESP32') throw new Error('Подключённое устройство не подходит для этой прошивки.');
  assertCompatible(loader.chip.CHIP_NAME, await loader.readReg(0x3ff5a000), await loader.readReg(0x3ff5a018));
  await loader.runStub();
  const size=await loader.detectFlashSize();
  if(size!=='4MB') throw new Error('Не удалось подтвердить нужный объём памяти (4 МБ). Обратитесь к продавцу.');
  const fileArray=await loadImages(images);
  const finished=fileArray.reduce((acc,file)=>{acc.push((acc.at(-1)||0)+file.data.length);return acc},[]);
  const total=finished.at(-1); if(!total || fileArray.length!==images.length) throw new Error('Не удалось загрузить прошивку. Обновите страницу.');
  onUpdate({phase:'write',value:0});
  await loader.writeFlash({fileArray,flashMode:'dio',flashFreq:'40m',flashSize:'4MB',eraseAll:false,compress:true,
    reportProgress:(fileIndex,written,fileTotal)=>{const prev=finished[fileIndex-1]||0; const expected=fileArray[fileIndex].data.length; const portion=fileTotal>0?Math.min(1,written/fileTotal):0; onUpdate({phase:'write',value:Math.min(99,Math.floor(100*(prev+portion*expected)/total))});}});
  onUpdate({phase:'verified',value:100});
  try { await loader.after('hard_reset'); return {reset:true}; } catch {return {reset:false};}
}
