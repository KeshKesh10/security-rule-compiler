// @vitest-environment jsdom
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";

afterEach(() => {
  vi.unstubAllGlobals();
});

test("editing a compiled rule clears its AST, output, and simulation", async () => {
  document.body.innerHTML = '<div id="root"></div>';
  const ast = { name: "test", event_type: "network_connection" };
  vi.stubGlobal("fetch", vi.fn(async (url) => ({
    ok: true,
    json: async () => url.endsWith("/compile")
      ? { ast, sigma: "title: original rule" }
      : {
          true_positives: 2, false_positives: 0, false_negatives: 0,
          true_negatives: 2, precision: 1, recall: 1, f1: 1, total_logs: 4,
        },
  })));
  await import("./main");

  fireEvent.click(await screen.findByRole("button", { name: "Compile Sigma" }));
  await screen.findByText("title: original rule");
  expect(screen.getByText("Generated AST")).toBeTruthy();

  fireEvent.click(screen.getByRole("button", { name: "Run simulation" }));
  await screen.findByText("Precision");

  fireEvent.change(screen.getByRole("textbox", { name: "Detection rule" }), {
    target: { value: "invalid" },
  });
  expect(screen.queryByText("title: original rule")).toBeNull();
  expect(screen.queryByText("Generated AST")).toBeNull();
  expect(screen.queryByText("Precision")).toBeNull();

  fireEvent.click(screen.getByRole("button", { name: "Run simulation" }));
  await waitFor(() => {
    expect(screen.getByText("Compile a valid rule before running the sample simulation.")).toBeTruthy();
  });
  expect(fetch).toHaveBeenCalledTimes(2);
});
