import "@fontsource/press-start-2p/400.css";
import "@fontsource/space-mono/400.css";
import "@fontsource/space-mono/700.css";
import React from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import "./index.css";

createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
