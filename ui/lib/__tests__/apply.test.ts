import { describe, it, expect, vi, beforeEach } from "vitest"

const applyBatch = vi.fn()
vi.mock("@/lib/admin-api", () => ({
  applyBatch: (...a: unknown[]) => applyBatch(...a),
}))
vi.mock("sonner", () => ({ toast: { success: vi.fn(), info: vi.fn(), error: vi.fn() } }))

import { applyDocuments } from "@/lib/apply"

const created = { kind: "Agent", name: "a", status: "created", code: 200 }
const invalid = { kind: "Agent", name: "b", status: "failed", error: "validation: metadata.name", code: 400 }

describe("applyDocuments", () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  it("reads the per-document results of a 207 Multi-Status", async () => {
    applyBatch.mockResolvedValue({ data: { results: [created, invalid] }, response: { ok: true, status: 207 } })
    const outcome = await applyDocuments("…")
    expect(outcome.httpError).toBeUndefined()
    expect(outcome.applied).toEqual([created])
    expect(outcome.failed).toEqual([invalid])
  })

  it("reads the per-document results of a 400 when every document failed", async () => {
    applyBatch.mockResolvedValue({ data: undefined, error: { results: [invalid] }, response: { ok: false, status: 400 } })
    const outcome = await applyDocuments("…")
    expect(outcome.httpError).toBeUndefined()
    expect(outcome.failed).toEqual([invalid])
    expect(outcome.applied).toEqual([])
  })

  it("reports a request-level failure without results", async () => {
    applyBatch.mockResolvedValue({ data: undefined, error: { title: "Unauthorized", status: 401 }, response: { ok: false, status: 401 } })
    const outcome = await applyDocuments("…")
    expect(outcome.httpError).toBe("HTTP 401")
  })
})
