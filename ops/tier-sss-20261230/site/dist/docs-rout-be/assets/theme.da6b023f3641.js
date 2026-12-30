// Theme toggle enhancement: CSS/checkbox works without JS; this only
// persists the choice in localStorage (never sent, no cookie).
"use strict";
const toggleEl=document.querySelector("[data-theme-toggle]");
if(toggleEl){const cur=document.documentElement.dataset.theme;
toggleEl.checked=cur==="dark";
toggleEl.addEventListener("change",()=>{const v=toggleEl.checked?"dark":"light";
document.documentElement.dataset.theme=v;
try{localStorage.setItem("rout-theme",v);}catch(e){}});}
