/* Local verification only; the selected file is never sent anywhere. */
(function(root,factory){const common=typeof module==='object'&&module.exports,hash=common?require('./sha256-stream.js'):root.EagleSha256;const api=factory(hash);if(common)module.exports=api;else root.EagleVisitor=api})(typeof globalThis!=='undefined'?globalThis:this,function(hash){
'use strict';
function scopeCategories(catalog,section){const tab=catalog.sections.find(x=>x.id===section&&x.visible),scope=tab?.categoryIds;return catalog.categories.filter(x=>x.visible&&(!scope?.length||scope.includes(x.id)))}
async function verifyFile(file,product,{signal,onProgress}={}){if(!file||!Number.isSafeInteger(file.size)||file.size<0)throw Error('Выберите локальный файл');if(!product||!Number.isSafeInteger(product.size)||product.size<=0||!/^[a-f0-9]{64}$/.test(product.sha256))throw Error('Контрольные данные карточки недействительны');if(signal?.aborted)throw new DOMException('Проверка отменена','AbortError');if(file.size!==product.size)return{state:'size-mismatch',actualSize:file.size,expectedSize:product.size};const digest=await hash.hashBlob(file,{signal,onProgress});return {state:digest===product.sha256?'match':'hash-mismatch',digest}}
return {scopeCategories,verifyFile};
});
