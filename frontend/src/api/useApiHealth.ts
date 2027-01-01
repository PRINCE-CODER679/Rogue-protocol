import { useEffect, useState } from "react";
import { apiClient } from "./client";
import type { HealthResponse } from "../types/agentshield";

const STARTUP_WINDOW_MS = 75_000;
const POLL_MS = 20_000;

export function useApiHealth() {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [phase, setPhase] = useState<"connecting" | "starting" | "connected" | "failed">("connecting");
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    let cancelled = false;
    let timer: number;
    let failuresSince: number | undefined;

    // Schedule after each response so a slow server cannot accumulate probes.
    async function poll() {
      const started = Date.now();
      try {
        const result = await apiClient.getHealth();
        if (cancelled) return;
        if (result.status !== "ok") throw new Error("API not ready");
        failuresSince = undefined;
        setHealth(result);
        setPhase("connected");
        timer = window.setTimeout(poll, POLL_MS);
      } catch {
        if (cancelled) return;
        failuresSince ??= started;
        const expired = Date.now() - failuresSince >= STARTUP_WINDOW_MS;
        setHealth(null);
        setPhase(expired ? "failed" : "starting");
        timer = window.setTimeout(poll, expired ? POLL_MS : 2_000);
      }
    }
    timer = window.setTimeout(poll, 0);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [attempt]);

  const checkingHealth = phase === "connecting" || phase === "starting";
  const checkHealth = () => {
    if (checkingHealth) return;
    setPhase("connecting");
    setAttempt((n) => n + 1);
  };
  return { health, checkingHealth, checkHealth, phase };
}
