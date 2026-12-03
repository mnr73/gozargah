import { createApp } from "vue";

import { createPinia } from "pinia";

import App from "./App.vue";
import { createRouter } from "./router";
import "./style.css";

const app = createApp(App);
app.use(createPinia());
app.use(createRouter());
app.mount("#app");
