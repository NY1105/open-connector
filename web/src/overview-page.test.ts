import type { ActionDefinition, AppData, ProviderDefinition, RunLog } from "./model";

import { I18nProvider } from "@embra/i18n/react";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router";
import { describe, expect, it } from "vitest";
import { createAppI18n } from "./i18n";
import { createCallTrend, OverviewPage } from "./overview-page";

describe("OverviewPage", () => {
  it("renders recent calls grouped by provider", () => {
    const markup = renderOverview({
      ...overviewData,
      providers: [...overviewData.providers, provider("gmail", "Gmail", [action("gmail.send_email", true)])],
      runs: [
        { ...run("gmail-1", true), service: "gmail", actionId: "mail.send_email" },
        { ...run("gmail-2", true), service: "gmail", actionId: "mail.list_messages" },
      ],
    });

    expect(markup).toContain("overview-recent-calls-panel");
    expect(markup).toContain("Recent Calls");
    expect(markup).toContain("Gmail");
    expect(markup).toContain("2 calls");
    expect(markup).toMatch(/href="\/runs\?service=gmail"/);
  });

  it("limits recent calls to seven providers", () => {
    const providers = Array.from({ length: 8 }, (_, index) =>
      provider(`service${index + 1}`, `Service ${index + 1}`, [action(`service${index + 1}.run`, true)]),
    );
    const runs = providers.map((item, index) => ({
      ...run(`service-${index + 1}`, true),
      service: item.service,
      actionId: `${item.service}.run`,
    }));

    const markup = renderOverview({ ...overviewData, providers, runs });

    expect(markup.match(/class="overview-recent-call-row"/g) ?? []).toHaveLength(7);
    expect(markup).toContain("Service 7");
    expect(markup).not.toContain("Service 8");
  });

  it("renders service call trend without service navigation links", () => {
    const markup = renderOverview({
      ...overviewData,
      providers: [
        ...overviewData.providers,
        provider("gmail", "Gmail", [action("gmail.send_email", true)]),
        provider("slack", "Slack", [action("slack.post_message", true)]),
      ],
      runs: [
        {
          ...run("gmail-1", true),
          service: "gmail",
          actionId: "gmail.send_email",
          startedAt: "2026-07-04T09:00:00.000Z",
        },
        {
          ...run("gmail-2", true),
          service: "gmail",
          actionId: "gmail.send_email",
          startedAt: "2026-07-04T10:00:00.000Z",
        },
        {
          ...run("slack-1", true),
          service: "slack",
          actionId: "slack.post_message",
          startedAt: "2026-07-05T09:00:00.000Z",
        },
      ],
    });

    expect(markup).toContain("overview-call-trend-panel");
    expect(markup).toContain("Tool Call Trend");
    expect(markup).toContain("Gmail");
    expect(markup).toContain("Slack");
    expect(markup).toContain("2 calls");
    expect(markup).toContain("1 call");
    expect(markup).not.toMatch(/<a class="overview-call-trend-legend-row" href=/);
    expect(markup).toMatch(/href="\/runs\?service=gmail"/);
    expect(markup).toMatch(/href="\/runs\?service=slack"/);
  });

  it("renders three capability cell links", () => {
    const markup = renderOverview();

    expect(markup.match(/class="overview-capability-cell"/g) ?? []).toHaveLength(3);
    expect(markup).toMatch(/class="overview-capability-cell" href="\/providers"/);
    expect(markup).toMatch(/class="overview-capability-cell" href="\/actions"/);
    expect(markup).toMatch(/class="overview-capability-cell" href="\/runs"/);
  });

  it("shows recent run failures as run health attention state", () => {
    const markup = renderOverview();

    expect(markup).toContain("Run Health");
    expect(markup).toContain("Recent failures");
    expect(markup).toContain("Needs attention");
  });

  it("shows empty states when there are no runs", () => {
    const markup = renderOverview({ ...overviewData, runs: [] });

    expect(markup).toContain("No call trend yet");
    expect(markup).toContain("No recent calls");
  });
});

describe("createCallTrend", () => {
  it("uses server-aggregated 30-day runTrend buckets even when data.runs only contains 50 runs from today", () => {
    const todayRuns = Array.from({ length: 50 }, (_, index) => ({
      ...run(`today-${index}`, true),
      service: "linear",
      actionId: "linear.call",
      startedAt: `2026-12-18T08:${String(index).padStart(2, "0")}:00.000Z`,
    }));

    const trend = createCallTrend({
      ...overviewData,
      providers: [
        provider("linear", "Linear", []),
        provider("gmail", "Gmail", []),
        provider("vault", "Vault", []),
        provider("airtable", "Airtable", []),
        provider("posthog", "PostHog", []),
      ],
      runs: todayRuns,
      runTrend: {
        days: 30,
        startDay: "2026-11-19",
        endDay: "2026-12-18",
        buckets: [
          { day: "2026-12-15", service: "linear", count: 674 },
          { day: "2026-12-15", service: "gmail", count: 4 },
          { day: "2026-12-16", service: "linear", count: 1703 },
          { day: "2026-12-16", service: "gmail", count: 39 },
          { day: "2026-12-16", service: "airtable", count: 21 },
          { day: "2026-12-16", service: "posthog", count: 13 },
          { day: "2026-12-17", service: "linear", count: 1532 },
          { day: "2026-12-17", service: "gmail", count: 190 },
          { day: "2026-12-17", service: "vault", count: 38 },
          { day: "2026-12-17", service: "airtable", count: 29 },
          { day: "2026-12-18", service: "linear", count: 447 },
          { day: "2026-12-18", service: "gmail", count: 152 },
          { day: "2026-12-18", service: "vault", count: 50 },
        ],
      },
    });

    expect(trend.days).toHaveLength(30);
    expect(trend.days[0]?.dateKey).toBe("2026-11-19");
    expect(trend.days[0]?.tick).toBe("11/19");
    expect(trend.days.at(-1)?.dateKey).toBe("2026-12-18");
    expect(trend.days.at(-1)?.tick).toBe("12/18");

    expect(trend.series.map((item) => ({ service: item.service, name: item.name, total: item.total }))).toEqual([
      { service: "linear", name: "Linear", total: 4356 },
      { service: "gmail", name: "Gmail", total: 385 },
      { service: "vault", name: "Vault", total: 88 },
      { service: "airtable", name: "Airtable", total: 50 },
    ]);

    expect(trend.days.find((day) => day.dateKey === "2026-12-15")).toMatchObject({
      series1: 674,
      series2: 4,
      series3: 0,
      series4: 0,
    });
    expect(trend.days.find((day) => day.dateKey === "2026-12-17")).toMatchObject({
      series1: 1532,
      series2: 190,
      series3: 38,
      series4: 29,
    });
    expect(trend.days.find((day) => day.dateKey === "2026-12-18")).toMatchObject({
      series1: 447,
      series2: 152,
      series3: 50,
      series4: 0,
    });
  });

  it("returns empty series when server runTrend has no buckets", () => {
    const trend = createCallTrend({
      ...overviewData,
      runs: [],
      runTrend: {
        days: 30,
        startDay: "2026-11-19",
        endDay: "2026-12-18",
        buckets: [],
      },
    });

    expect(trend.days).toHaveLength(30);
    expect(trend.series).toEqual([]);
  });

  it("falls back to data.runs when server omits runTrend", () => {
    const now = new Date();
    const todayIso = new Date(now.getFullYear(), now.getMonth(), now.getDate(), 10, 0, 0).toISOString();
    const yesterdayIso = new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1, 10, 0, 0).toISOString();

    const trend = createCallTrend({
      ...overviewData,
      providers: [provider("gmail", "Gmail", [])],
      runs: [
        { ...run("r1", true), service: "gmail", actionId: "gmail.list", startedAt: todayIso },
        { ...run("r2", true), service: "gmail", actionId: "gmail.list", startedAt: yesterdayIso },
      ],
    });

    expect(trend.days).toHaveLength(30);
    expect(trend.series).toEqual([
      expect.objectContaining({
        service: "gmail",
        name: "Gmail",
        total: 2,
      }),
    ]);
    expect(trend.days.filter((day) => day.series1 === 1)).toHaveLength(2);
  });
});

function renderOverview(data: AppData = overviewData): string {
  return renderToStaticMarkup(
    createElement(
      I18nProvider,
      { i18n: createAppI18n("en") },
      createElement(MemoryRouter, {}, createElement(OverviewPage, { data, onRefresh() {} })),
    ),
  );
}

const overviewData: AppData = {
  providers: [
    provider("clock", "Clock", [action("clock.now", true)]),
    provider("github", "GitHub", [action("github.catalog_entry", false)]),
  ],
  connections: [{ service: "github", authType: "oauth2", metadata: {} }],
  oauthConfigs: [],
  runtimeTokens: [],
  runs: [
    run("failed", false),
    run("success-1", true),
    run("success-2", true),
    run("success-3", true),
    run("success-4", true),
    run("success-5", true),
  ],
};

function provider(service: string, displayName: string, actions: ActionDefinition[]): ProviderDefinition {
  return {
    service,
    displayName,
    categories: [],
    authTypes: ["no_auth"],
    auth: [{ type: "no_auth" }],
    actions,
  };
}

function action(id: string, locallyExecutable: boolean): ActionDefinition {
  return {
    id,
    service: id.split(".")[0] ?? "service",
    name: id,
    description: "",
    requiredScopes: [],
    inputSchema: {},
    outputSchema: {},
    execution: {
      locallyExecutable,
      catalogOnly: !locallyExecutable,
      requiredAuthTypes: [],
      noAuthRunnable: true,
      needsCredential: false,
    },
  };
}

function run(id: string, ok: boolean): RunLog {
  return {
    id,
    service: ok ? "hackernews" : "notion",
    actionId: ok ? "hackernews.get_best_stories" : "notion.append_block",
    caller: "web",
    startedAt: "2026-07-06T09:00:00.000Z",
    completedAt: "2026-07-06T09:00:00.727Z",
    durationMs: 727,
    ok,
    inputSummary: {},
  };
}
