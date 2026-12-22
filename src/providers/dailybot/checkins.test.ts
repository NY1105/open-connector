import type { ProviderFetch } from "../provider-runtime.ts";

import { Validator } from "@cfworker/json-schema";
import { describe, expect, it } from "vitest";
import { dailybotActions } from "./actions.ts";
import { dailybotActionHandlers } from "./runtime.ts";

const checkinId = "11111111-1111-4111-8111-111111111111";
const questionId = "22222222-2222-4222-8222-222222222222";
const userId = "33333333-3333-4333-8333-333333333333";
const answer = { uuid: questionId, index: 0, response: "Shipped" };

describe("dailybot check-in requests", () => {
  it("lists check-ins with the documented query parameters", async () => {
    const { requests, context } = stubDailybot({ count: 1, results: [{ id: checkinId, name: "Standup" }] });

    const result = await dailybotActionHandlers.list_checkins(
      { date: "2026-12-22", include_summary: true, include_pending_users: false, page: 2, page_size: 10 },
      context,
    );

    expect(result).toEqual({ count: 1, checkins: [{ id: checkinId, name: "Standup" }] });
    expect(requests).toEqual([
      {
        method: "GET",
        url: "https://api.dailybot.com/v1/checkins/?date=2026-12-22&include_summary=true&include_pending_users=false&page=2&page_size=10",
        apiKey: "test-key",
        body: undefined,
      },
    ]);
  });

  it("reads the detail endpoint because it is the one that returns questions", async () => {
    const detail = { id: checkinId, name: "Standup", questions: [{ uuid: questionId, index: 0, question: "Today?" }] };
    const { requests, context } = stubDailybot(detail);

    const result = await dailybotActionHandlers.get_checkin({ checkin_uuid: checkinId }, context);

    expect(result).toEqual({ checkin: detail });
    expect(requests[0]).toMatchObject({
      method: "GET",
      url: `https://api.dailybot.com/v1/checkins/${checkinId}/detail/`,
    });
  });

  it("lists responses and maps user_uuid to the user parameter", async () => {
    const { requests, context } = stubDailybot({ count: 0, results: [] });

    const result = await dailybotActionHandlers.list_checkin_responses(
      { checkin_uuid: checkinId, start_date: "2026-12-21", end_date: "2026-12-22", user_uuid: userId },
      context,
    );

    expect(result).toEqual({ count: 0, responses: [] });
    expect(requests[0]).toMatchObject({
      method: "GET",
      url: `https://api.dailybot.com/v1/checkins/${checkinId}/responses/?start_date=2026-12-21&end_date=2026-12-22&user=${userId}`,
    });
  });

  it("submits answers with the highest question index and the optional date", async () => {
    const { requests, context } = stubDailybot({ uuid: "response-id" }, 201);
    const responses = [{ ...answer, index: 3 }, answer];

    const result = await dailybotActionHandlers.submit_checkin_response(
      { checkin_uuid: checkinId, responses, response_date: "2026-12-22" },
      context,
    );
    await dailybotActionHandlers.submit_checkin_response({ checkin_uuid: checkinId, responses: [answer] }, context);

    expect(result).toEqual({ response: { uuid: "response-id" } });
    expect(requests).toMatchObject([
      {
        method: "POST",
        url: `https://api.dailybot.com/v1/checkins/${checkinId}/responses/`,
        body: { responses, last_question_index: 3, response_date: "2026-12-22" },
      },
      { body: { responses: [answer], last_question_index: 0 } },
    ]);
    expect(requests[1]!.body).not.toHaveProperty("response_date");
  });
});

describe("dailybot check-in failures", () => {
  it.each(["list_checkins", "get_checkin", "list_checkin_responses", "submit_checkin_response"] as const)(
    "%s keeps the provider status and message",
    async (name) => {
      const { context } = stubDailybot({ detail: "Not allowed" }, 403);

      await expect(
        dailybotActionHandlers[name]({ checkin_uuid: checkinId, responses: [answer] }, context),
      ).rejects.toMatchObject({ status: 403, message: "Not allowed" });
    },
  );

  it.each(["get_checkin", "list_checkin_responses", "submit_checkin_response"] as const)(
    "%s rejects a missing check-in UUID before any request",
    async (name) => {
      const { requests, context } = stubDailybot({});

      await expect(dailybotActionHandlers[name]({ responses: [answer] }, context)).rejects.toMatchObject({
        status: 400,
      });
      expect(requests).toEqual([]);
    },
  );
});

describe("dailybot check-in input schemas", () => {
  it.each([
    { name: "list_checkins", input: {}, valid: true },
    { name: "list_checkins", input: { page_size: 201 }, valid: false },
    { name: "list_checkins", input: { search: "x".repeat(257) }, valid: false },
    { name: "list_checkins", input: { date: "22/12/2026" }, valid: false },
    { name: "list_checkins", input: { only_pending: true }, valid: false },
    { name: "get_checkin", input: { checkin_uuid: checkinId }, valid: true },
    { name: "get_checkin", input: { checkin_uuid: "standup" }, valid: false },
    { name: "list_checkin_responses", input: { checkin_uuid: checkinId }, valid: true },
    { name: "list_checkin_responses", input: { checkin_uuid: checkinId, user_uuid: "me" }, valid: false },
    { name: "submit_checkin_response", input: { checkin_uuid: checkinId, responses: [answer] }, valid: true },
    { name: "submit_checkin_response", input: { checkin_uuid: checkinId }, valid: false },
    { name: "submit_checkin_response", input: { checkin_uuid: checkinId, responses: [] }, valid: false },
    {
      name: "submit_checkin_response",
      input: { checkin_uuid: checkinId, responses: [{ uuid: questionId, response: "Shipped" }] },
      valid: false,
    },
    {
      name: "submit_checkin_response",
      input: { checkin_uuid: checkinId, responses: [{ ...answer, response: "" }] },
      valid: false,
    },
  ])("$name accepts $input: $valid", ({ name, input, valid }) => {
    const action = dailybotActions.find((candidate) => candidate.name === name)!;

    expect(new Validator(action.inputSchema).validate(input).valid).toBe(valid);
  });
});

interface RecordedRequest {
  method?: string;
  url: string;
  apiKey: string | null;
  body: unknown;
}

function stubDailybot(payload: unknown, status = 200) {
  const requests: RecordedRequest[] = [];
  const fetcher: ProviderFetch = async (url, init) => {
    requests.push({
      method: init?.method,
      url: String(url),
      apiKey: new Headers(init?.headers).get("X-API-KEY"),
      body: init?.body === undefined ? undefined : JSON.parse(String(init.body)),
    });
    return new Response(JSON.stringify(payload), { status });
  };
  return { requests, context: { apiKey: "test-key", fetcher } };
}
