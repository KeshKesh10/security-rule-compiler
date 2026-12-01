// @vitest-environment jsdom
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, test, vi } from "vitest";

beforeEach(() => {
  vi.resetModules();
});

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

test("generating a verified rule displays the DSL, AST, and Sigma", async () => {
  document.body.innerHTML = '<div id="root"></div>';
  const dsl = "alert on network_connection count >= 2 within 5m";
  const ast = { name: "generated", event_type: "network_connection" };
  vi.stubGlobal("fetch", vi.fn(async () => ({
    ok: true,
    json: async () => ({
      verified: true, ast, sigma: "title: generated rule",
      attempts: [{ output: dsl, errors: [] }],
    }),
  })));
  await import("./main");

  fireEvent.change(await screen.findByRole("textbox", { name: "Generation request" }), {
    target: { value: "  Detect two TCP connections  " },
  });
  fireEvent.click(screen.getByRole("button", { name: "Generate rule" }));

  await screen.findByText("title: generated rule");
  expect(screen.getByRole("textbox", { name: "Detection rule" }).value).toBe(dsl);
  expect(screen.getByText("Generated AST")).toBeTruthy();
  expect(JSON.parse(fetch.mock.calls[0][1].body)).toEqual({
    prompt: "Detect two TCP connections", mode: "verified",
  });

  fireEvent.change(screen.getByRole("textbox", { name: "Detection rule" }), {
    target: { value: "modified" },
  });
  expect(screen.queryByText("title: generated rule")).toBeNull();
  expect(screen.queryByText("Generated AST")).toBeNull();
});

test.each(["validate", "compile", "generate"])(
  "%s shows the non-blocking management warning and clears it when edited",
  async (action) => {
    document.body.innerHTML = '<div id="root"></div>';
    const warning = {
      message: "This rule may match the synthetic management network 10.10.0.0/24.",
      hint: "Review the rule's IP scope before using it.",
    };
    const ast = { name: "test", event_type: "network_connection" };
    vi.stubGlobal("fetch", vi.fn(async () => ({
      ok: true,
      json: async () => ({
        valid: true, verified: true, ast, sigma: "title: rule",
        warnings: [warning], attempts: [{ output: "generated rule", errors: [] }],
      }),
    })));
    await import("./main");
    if (action === "generate") {
      fireEvent.change(await screen.findByRole("textbox", { name: "Generation request" }), {
        target: { value: "Detect network events" },
      });
    }
    const button = { validate: "Validate", compile: "Compile Sigma", generate: "Generate rule" }[action];
    fireEvent.click(await screen.findByRole("button", { name: button }));
    await screen.findByText(/synthetic management network 10\.10\.0\.0\/24/);
    expect(screen.getByText("Validation successful. Rule is supported and ready for compilation.")).toBeTruthy();
    fireEvent.change(screen.getByRole("textbox", { name: "Detection rule" }), {
      target: { value: "modified" },
    });
    expect(screen.queryByText(/synthetic management network 10\.10\.0\.0\/24/)).toBeNull();
  },
);

test.each(["unverified", "service error"])(
  "generation %s clears old results and displays the error",
  async (failure) => {
    document.body.innerHTML = '<div id="root"></div>';
    vi.stubGlobal("fetch", vi.fn(async (url) => {
      if (url.endsWith("/compile")) {
        return { ok: true, json: async () => ({
          ast: { name: "old", event_type: "network_connection" }, sigma: "title: old rule",
        }) };
      }
      if (failure === "service error") {
        return { ok: false, status: 503, json: async () => ({ detail: { message: "Vertex unavailable" } }) };
      }
      return { ok: true, json: async () => ({
        verified: false, ast: null, sigma: null,
        attempts: [{ output: "invalid", errors: [{ field: "rule", message: "Unsupported rule" }] }],
      }) };
    }));
    await import("./main");

    fireEvent.click(await screen.findByRole("button", { name: "Compile Sigma" }));
    await screen.findByText("title: old rule");
    fireEvent.change(screen.getByRole("textbox", { name: "Generation request" }), {
      target: { value: "Detect a network event" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Generate rule" }));
    await screen.findByText(failure === "service error" ? "Vertex unavailable" : "Unsupported rule");
    expect(screen.queryByText("title: old rule")).toBeNull();
    expect(screen.queryByText("Generated AST")).toBeNull();
  },
);
