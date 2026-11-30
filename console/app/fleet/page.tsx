"use client";

import { FleetPanel } from "@/components/control/FleetPanel";

// Run K engagements concurrently, fire-and-forget, under one global budget + egress governor.
// The whole view lives in FleetPanel (it reads the control-plane token + engagement list from the
// shared control context and talks to /api/queue). Additive: it never perturbs the single-run stream.
export default function FleetPage() {
  return <FleetPanel />;
}
