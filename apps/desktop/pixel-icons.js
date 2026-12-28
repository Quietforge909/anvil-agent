"use strict";
/* Original 16 × 16 integer-grid icons. No font glyphs or external icon assets. */
const PixelIcons = (() => {
  const paths = Object.freeze({
    chat:'M2 2h12v10H7l-4 3v-3H2zm2 2v6h2v2l2-2h4V4z',
    agents:'M2 1h4v5H2zm8 0h4v5h-4zM1 7h6v4H1zm8 0h6v4H9zM6 11h4v4H6z',
    connection:'M1 3h6v6H5v3h6V9H9V3h6v6h-2v5H3V9H1zm2 2v2h2V5zm8 0v2h2V5z',
    settings:'M6 1h4v2h2v2h3v6h-3v2h-2v2H6v-2H4v-2H1V5h3V3h2zm0 5v4h4V6z',
    storage:'M2 2h12v12H2zm2 2v2h8V4zm0 4v2h8V8zm0 4h8v-1H4z',
    transfer:'M1 4h9V1l5 4-5 4V6H1zm14 6H6V7l-5 4 5 4v-3h9z',
    pair:'M1 2h5v5H1zm9 0h5v5h-5zM3 8h2v3h6V8h2v5H9v2H7v-2H3z',
    queue:'M1 2h10v2H1zm0 5h10v2H1zm0 5h7v2H1zm11-4h2v3h2v2h-2v3h-2v-3H9v-2h3z',
    goal:'M3 1h10v2H3zM1 3h2v10H1zm12 0h2v10h-2zM3 13h10v2H3zm2-8h6v6H5zm2 2v2h2V7z',
    stop:'M3 3h10v10H3z',
    resume:'M4 2h2v1h2v1h2v1h2v1h2v4h-2v1h-2v1H8v1H6v1H4z',
    research:'M2 1h8v2H4v10h7v2H2zm4 4h5v2H6zm5-2h3v3h-3zm-1 4h5v5h-5zm2 5h2v2h2v2h-3v-2h-1z',
    file:'M3 1h7v2H5v10h7V6h2v9H3zm7 0h2v2h2v3h-4zM6 7h4v1H6zm0 3h4v1H6z',
    job:'M1 3h14v11H1zm2 2v7h10V5zm1 1h2v1h1v2H6v1H4V9h1V7H4zm4 4h4v1H8z',
    thinking:'M5 1h6v2h2v7h-2v2H9v3H7v-3H5v-2H3V3h2zm0 3v5h2v1h2V9h2V4z',
    compaction:'M2 1h12v2H2zm2 3h8v2h-2v2h2v2H4V8h2V6H4zm-2 8h12v3H2z',
    folder:'M1 3h5v2h9v9H1zm2 4v5h10V7z',
    attach:'M5 1h7v2h2v9h-2v3H5v-2H3V5h2v7h2v1h3v-2h2V4h-2V3H7v7H5z',
    schedule:'M3 1h2v2h6V1h2v2h2v12H1V3h2zm0 6v6h10V7zm3 1h2v2h3v2H6z',
    send:'M7 1h2v2h2v2h2v2h2v2h-3V7h-2V5H9v10H7V5H6v2H4v2H1V7h2V5h2V3h2z',
    plus:'M7 2h2v5h5v2H9v5H7V9H2V7h5z',
    close:'M3 2h2v2h2v2h2V4h2V2h2v3h-2v2H9v2h2v2h2v3h-2v-2H9v-2H7v2H5v2H3v-3h2V9h2V7H5V5H3z',
    notebook:'M3 1h11v14H3v-2H1v-2h2V9H1V7h2V5H1V3h2zm2 2v10h7V3zm2 2h3v1H7zm0 3h3v1H7z',
    screen:'M1 2h14v10H9v2h3v1H4v-1h3v-2H1zm2 2v6h10V4z',
    office:'M2 3h12v2H2zm1 3h4v4H3zm6 0h4v4H9zM1 11h14v2H3v2H1zm12 2h2v2h-2z',
    list:'M1 2h2v2H1zm4 0h10v2H5zM1 7h2v2H1zm4 0h10v2H5zM1 12h2v2H1zm4 0h10v2H5z',
    shield:'M7 1h2v1h4v2h2v5h-2v3h-2v2H9v1H7v-1H5v-2H3V9H1V4h2V2h4zm0 3H5v1H3v3h2v3h2v1h2v-1h2V8h2V5h-2V4z',
    check:'M1 8h2v2h2v2h2v-2h2V8h2V6h2V4h2v3h-2v2h-2v2H9v2H7v2H5v-2H3v-2H1z',
    search:'M3 1h7v2h2v7h-2v2H3v-2H1V3h2zm0 3v5h1v1h5V9h1V4H9V3H4v1zm8 7h2v2h2v2h-3v-2h-1z',
    edit:'M11 1h2v1h1v1h1v2h-2V4h-1V3h-1zm-1 3h2v1h1v2h-2v2H9v2H7v2H5v2H1v-4h2V9h2V7h2V5h2zM3 12v1h1v-1z',
    mail:'M1 3h14v11H1zm2 2v1h2v2h2v1h2V8h2V6h2V5zm0 4v3h10V9h-2v2H5V9z',
    export:'M1 7h2v6h10V7h2v8H1zM7 1h2v2h2v2h2v2h-3V5H9v6H7V5H6v2H3V5h2V3h2z',
    pause:'M3 2h4v12H3zm6 0h4v12H9z',
    power:'M7 1h2v7H7zM3 3h2v2H3v6h2v2h6v-2h2V5h-2V3h2v2h2v7h-2v3H3v-3H1V5h2z',
    wait:'M2 1h12v2H2zm1 3h2v2h2v1h2V6h2V4h2v3h-2v2h2v3h-2v-2H9V9H7v1H5v2H3V9h2V7H3zm-1 9h12v2H2z',
  });
  const aliases=Object.freeze({main:'chat',navigation:'office',group:'agents',message:'mail',radio:'mail',compact:'compaction',command:'job',tool:'job',write:'edit',patch:'edit',read:'file',browser:'research',skill:'notebook',credential:'shield',hardware:'screen',play:'resume',run:'resume',download:'transfer',upload:'export',memory:'notebook'});
  const canonical=name=>Object.hasOwn(paths,name)?name:(aliases[name]||'file');
  function create(name,{size=16,label}={}) {
    const svg=document.createElementNS('http://www.w3.org/2000/svg','svg');
    svg.setAttribute('viewBox','0 0 16 16');svg.setAttribute('width',String(size));svg.setAttribute('height',String(size));
    svg.setAttribute('class','pixel-icon');svg.setAttribute('shape-rendering','crispEdges');svg.dataset.icon=canonical(name);
    if(label){svg.setAttribute('role','img');svg.setAttribute('aria-label',label);}else svg.setAttribute('aria-hidden','true');
    const path=document.createElementNS(svg.namespaceURI,'path');path.setAttribute('d',paths[canonical(name)]);path.setAttribute('fill','currentColor');path.setAttribute('fill-rule','evenodd');svg.append(path);return svg;
  }
  function apply(root=document) {for(const node of root.querySelectorAll('[data-pixel-icon]')) {const name=node.dataset.pixelIcon;if(node.dataset.pixelApplied===name)continue;node.replaceChildren(create(name,{label:node.dataset.iconLabel}));node.dataset.pixelApplied=name;}}
  return Object.freeze({create,apply,names:Object.freeze(Object.keys(paths)),canonical});
})();
PixelIcons.apply(document);
