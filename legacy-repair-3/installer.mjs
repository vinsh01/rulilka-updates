import {ESPLoader,Transport} from './vendor/esptool-js-0.8.0.mjs';
import {flashLegacy} from './flash-core.mjs';
const button=document.querySelector('#start'),status=document.querySelector('#status'),progress=document.querySelector('#progress'),log=document.querySelector('#log');
let busy=false,writing=false;
const describe=(message,state='')=>{status.textContent=message; status.dataset.state=state;};
const terminal={clean:()=>{log.textContent=''},writeLine:text=>{log.textContent+=`${text}\n`;log.scrollTop=log.scrollHeight},write:text=>{log.textContent+=text;log.scrollTop=log.scrollHeight}};
async function loadImages(images){return await Promise.all(images.map(async image=>{const response=await fetch('./firmware/'+image.name,{cache:'no-store'});if(!response.ok)throw new Error('Не удалось загрузить файл прошивки. Обновите страницу.');return {address:image.address,data:new Uint8Array(await response.arrayBuffer())}}))}
const onUpdate=({phase,value})=>{writing=true;progress.hidden=false;progress.value=value;describe(phase==='verified'?'Запись проверена. Перезапускаем устройство…':`Запись прошивки: ${value}%. Не отключайте USB.`)};
function browserAvailable(){return isSecureContext && 'serial' in navigator;}
if(!browserAvailable()){button.disabled=true;describe('Откройте страницу в Chrome или Edge на компьютере через HTTPS. На этом устройстве USB-прошивка из браузера недоступна.','error');}
window.addEventListener('beforeunload',event=>{if(writing&&busy){event.preventDefault();event.returnValue='';}});
button.addEventListener('click',async()=>{if(busy||!browserAvailable())return;busy=true;writing=false;button.disabled=true;progress.hidden=true;progress.value=0;log.textContent='';let transport;
 try {describe('Выберите USB-порт Рулилки…');const port=await navigator.serial.requestPort();transport=new Transport(port,false);const loader=new ESPLoader({transport,baudrate:115200,romBaudrate:115200,terminal});describe('Подключаемся к Рулилке…');const result=await flashLegacy(loader,loadImages,onUpdate);describe(result.reset?'Прошивка установлена и проверена. Можно отключить USB и проверить руление в Zwift.':'Прошивка установлена и проверена. Переподключите USB для запуска.','done');button.textContent='Прошить ещё раз';}
 catch(error){if(error?.name==='NotFoundError'&&!writing){describe('Порт не выбран. Подключите USB и повторите.');}else {const msg=String(error?.message||error);terminal.writeLine(msg);describe(writing?'Запись не завершена. Не используйте устройство до повторной успешной установки. Проверьте USB-кабель и повторите.':'Подключение не выполнено. '+(msg.startsWith('Подключённое')||msg.startsWith('Не удалось')?msg:'Проверьте кабель передачи данных, закройте другие программы и попробуйте снова.'),'error');} }
 finally {if(transport){try{await transport.disconnect()}catch(e){terminal.writeLine(String(e));}}busy=false;writing=false;button.disabled=!browserAvailable();}
});
