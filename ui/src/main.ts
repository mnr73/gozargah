import { createApp } from "vue";

import { createPinia } from "pinia";

import App from "./App.vue";
import { setTransport } from "./modules/transport";
import { createTauriTransport, isTauri } from "./modules/transport-tauri";
import { createRouter } from "./router";
import "./style.css";

// in the desktop shell the page talks to the daemon through Tauri commands; in a browser through HTTP
if (isTauri()) setTransport(createTauriTransport());

const app = createApp(App);
app.use(createPinia());
app.use(createRouter());
app.mount("#app");
