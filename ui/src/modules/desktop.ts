/** Calls that exist only in the desktop shell. In a browser `isTauri()` is false and none of these is ever called. */
import { invoke } from "@tauri-apps/api/core";

export const startService = () => invoke<void>("start_service");
export const autostartGet = () => invoke<boolean>("autostart_get");
export const autostartSet = (enabled: boolean) => invoke<void>("autostart_set", { enabled });
export const serviceCheck = () => invoke<{ state: "not_installed" | "installed" }>("service_check");
