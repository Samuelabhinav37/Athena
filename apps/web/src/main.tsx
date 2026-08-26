import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import DashboardPrototype from "./DashboardPrototype";
import "./styles.css";

const Root = window.location.pathname === "/prototype/analyst-dashboard"
  ? DashboardPrototype
  : App;

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <Root />
  </StrictMode>
);
