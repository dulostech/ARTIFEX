"use client";

import * as React from "react";

import { C2Workspace } from "@/components/c2/c2-workspace";

export default function C2Page() {
  "use no memo";

  return (
    <React.Suspense fallback={null}>
      <C2Workspace />
    </React.Suspense>
  );
}
