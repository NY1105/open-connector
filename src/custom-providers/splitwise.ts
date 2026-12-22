import type {
  ActionDefinition,
  CredentialValidationResult,
  CredentialValidators,
  ExecutionContext,
  ProviderDefinition,
  ProviderExecutors,
  ProviderProxyExecutor,
  ResolvedCredential,
  TransitFileWriter,
} from "../core/types.ts";
import type { CustomProvider } from "../provider.ts";
import type { ProviderRequestContext } from "../providers/provider-runtime.ts";

import {
  compactObject,
  optionalBoolean,
  optionalInteger,
  optionalNumber,
  optionalRecord,
  optionalScalarString,
  optionalString,
} from "../core/cast.ts";
import { s } from "../core/json-schema.ts";
import { defineProviderAction } from "../core/provider-definition.ts";
import { defineProviderExecutors } from "../providers/provider-executors.ts";
import { defineProviderProxy } from "../providers/provider-proxy.ts";
import {
  createProviderFetch,
  encodeNonDotPathSegment,
  providerInputError,
  ProviderRequestError,
  providerResponseError,
  providerUserAgent,
  readProviderErrorTextBody,
  readProviderJsonBody,
  requiredInputString,
  requiredResponseRecord,
  runProviderRequest,
  setSearchParams,
  withRetryAfterSeconds,
} from "../providers/provider-runtime.ts";

const service = "splitwise";
const requestLabel = "Splitwise";
export const splitwiseWebOrigin = "https://secure.splitwise.com";
export const splitwiseApiBaseUrl: string = `${splitwiseWebOrigin}/api/v3.0`;
const splitwiseCsrfTtlMs = 15 * 60 * 1000;
const splitwiseCsrfCacheMaxEntries = 64;

type SplitwiseAuth = { mode: "api_key"; apiKey: string } | { mode: "session_cookie"; cookieHeader: string };

interface SplitwiseProviderContext extends ProviderRequestContext {
  auth: SplitwiseAuth;
  transitFiles?: TransitFileWriter;
}

const splitwiseCsrfCache = new Map<string, { token: string; fetchedAt: number }>();

/** Reset the in-memory CSRF token cache (primarily for tests). */
export function clearSplitwiseCsrfCache(): void {
  splitwiseCsrfCache.clear();
}

/**
 * Normalize a user-supplied Splitwise web session cookie into a valid Cookie header.
 * Accepts either a raw `_splitwise_session` value or a Cookie header containing `_splitwise_session=...`.
 */
export function normalizeSplitwiseSessionCookie(value: unknown): string {
  const raw = requiredInputString(value, "sessionCookie");
  if (/[\r\n]/u.test(raw)) {
    throw providerInputError("sessionCookie must not contain newline characters.");
  }
  const stripped = raw.replace(/^cookie:\s*/iu, "").trim();
  if (!stripped) {
    throw providerInputError("sessionCookie is required.");
  }
  const sessionPair = stripped.match(/(?:^|;\s*)_splitwise_session=([^;\s]+)/u);
  if (sessionPair) {
    return stripped;
  }
  if (stripped.includes("=") || stripped.includes(";")) {
    throw providerInputError(
      "sessionCookie must be a raw _splitwise_session value or a Cookie header containing _splitwise_session=<value>.",
    );
  }
  return `_splitwise_session=${stripped}`;
}

function resolveSplitwiseAuth(credential: ResolvedCredential | undefined): SplitwiseAuth {
  if (!credential) {
    throw new ProviderRequestError(
      401,
      "Missing Splitwise credentials. Connect with a Web Session Cookie (_splitwise_session) or Splitwise Pro API key.",
    );
  }
  if (credential.authType === "api_key") {
    const apiKey = credential.apiKey.trim();
    if (!apiKey) {
      throw new ProviderRequestError(401, "Splitwise API key is empty.");
    }
    return { mode: "api_key", apiKey };
  }
  if (credential.authType === "custom_credential") {
    return {
      mode: "session_cookie",
      cookieHeader: normalizeSplitwiseSessionCookie(credential.values.sessionCookie),
    };
  }
  throw new ProviderRequestError(
    401,
    `Unsupported Splitwise credential type "${credential.authType}". Use Web Session Cookie or API Key.`,
  );
}

function extractSplitwiseCsrfToken(html: string): string | undefined {
  const patterns = [
    /<meta\s+[^>]*name=["']csrf-token["'][^>]*content=["']([^"']+)["'][^>]*>/iu,
    /<meta\s+[^>]*content=["']([^"']+)["'][^>]*name=["']csrf-token["'][^>]*>/iu,
  ];
  for (const pattern of patterns) {
    const match = html.match(pattern);
    const token = match?.[1]?.trim();
    if (token) return token;
  }
  return undefined;
}

async function fetchSplitwiseCsrfToken(
  cookieHeader: string,
  fetcher: typeof fetch,
  signal?: AbortSignal,
  forceRefresh = false,
): Promise<{ token: string; fromCache: boolean }> {
  if (!forceRefresh) {
    const cached = splitwiseCsrfCache.get(cookieHeader);
    if (cached && Date.now() - cached.fetchedAt < splitwiseCsrfTtlMs) {
      return { token: cached.token, fromCache: true };
    }
  }

  const response = await fetcher(`${splitwiseWebOrigin}/`, {
    method: "GET",
    headers: {
      "accept": "text/html,application/xhtml+xml",
      "cookie": cookieHeader,
      "user-agent": providerUserAgent,
    },
    signal,
  });

  if (response.status === 401 || response.status === 403 || response.url.includes("/login")) {
    splitwiseCsrfCache.delete(cookieHeader);
    throw new ProviderRequestError(
      401,
      "Splitwise session cookie is invalid or expired. Copy a fresh _splitwise_session cookie from secure.splitwise.com.",
    );
  }
  if (!response.ok) {
    throw new ProviderRequestError(response.status, `Failed to fetch Splitwise CSRF token (HTTP ${response.status}).`);
  }

  const html = await response.text();
  if (/id=["']new_user_session["']|name=["']credentials\[identity\]["']/iu.test(html)) {
    splitwiseCsrfCache.delete(cookieHeader);
    throw new ProviderRequestError(
      401,
      "Splitwise session cookie is invalid or expired. Copy a fresh _splitwise_session cookie from secure.splitwise.com.",
    );
  }

  const token = extractSplitwiseCsrfToken(html);
  if (!token) {
    throw providerResponseError("Splitwise dashboard HTML did not include a csrf-token meta tag.");
  }

  if (splitwiseCsrfCache.size >= splitwiseCsrfCacheMaxEntries) {
    const oldestKey = splitwiseCsrfCache.keys().next().value;
    if (oldestKey !== undefined) {
      splitwiseCsrfCache.delete(oldestKey);
    }
  }
  splitwiseCsrfCache.set(cookieHeader, { token, fetchedAt: Date.now() });
  return { token, fromCache: false };
}

interface SplitwiseRequestInput {
  path: string;
  method?: "GET" | "POST";
  query?: Record<string, string | undefined>;
  body?: Record<string, unknown>;
}

interface SplitwiseExpenseUserInput {
  user_id?: number;
  first_name?: string;
  last_name?: string;
  email?: string;
  paid_share?: string | number;
  owed_share?: string | number;
}

const rawObjectSchema = s.looseObject("A JSON object returned by Splitwise.");
const rawObjectArraySchema = s.array("A list of JSON objects returned by Splitwise.", rawObjectSchema);
const noInputSchema = s.object("This action requires no input parameters.", {});

const expenseIdSchema = s.positiveInteger("The numeric Splitwise expense ID.");
const groupIdSchema = s.nonNegativeInteger(
  "The numeric Splitwise group ID. Use 0 for non-group expenses when creating or filtering.",
);

const costSchema = s.anyOf("Total expense cost as a decimal string (for example `45.50`) or positive number.", [
  s.nonEmptyString("Decimal string cost, for example `45.50`."),
  s.number("Numeric cost value, serialized as a decimal string.", { exclusiveMinimum: 0 }),
]);

const shareAmountSchema = s.anyOf("Share amount as a decimal string (for example `22.75`) or non-negative number.", [
  s.nonEmptyString("Decimal string share amount, for example `22.75`."),
  s.number("Numeric share amount, serialized as a string.", { minimum: 0 }),
]);

const expenseUserShareSchema = s.object(
  "One participant share entry, flattened into Splitwise `users__{index}__{field}` parameters.",
  {
    user_id: s.positiveInteger("Existing Splitwise user ID."),
    first_name: s.nonEmptyString("First name when inviting a participant by email."),
    last_name: s.string("Last name when inviting a participant by email."),
    email: s.email("Participant email address when `user_id` is omitted."),
    paid_share: shareAmountSchema,
    owed_share: shareAmountSchema,
  },
  {
    optional: ["user_id", "first_name", "last_name", "email", "paid_share", "owed_share"],
  },
);

const repeatIntervalSchema = s.stringEnum(["never", "weekly", "fortnightly", "monthly", "yearly"], {
  description: "Recurring expense interval supported by Splitwise.",
});

const getGroupInputSchema = s.requiredObject("Input parameters for fetching a single Splitwise group.", {
  id: s.positiveInteger("The numeric Splitwise group ID."),
});

const getExpensesInputSchema = s.object(
  "Optional filters and pagination parameters for listing Splitwise expenses.",
  {
    group_id: groupIdSchema,
    friend_id: s.positiveInteger("Filter expenses involving this Splitwise friend user ID."),
    dated_after: s.nonEmptyString("Return expenses dated on or after this ISO 8601 timestamp."),
    dated_before: s.nonEmptyString("Return expenses dated on or before this ISO 8601 timestamp."),
    updated_after: s.nonEmptyString(
      "Return expenses updated after this ISO 8601 timestamp (used for incremental sync).",
    ),
    updated_before: s.nonEmptyString("Return expenses updated before this ISO 8601 timestamp."),
    limit: s.positiveInteger("Maximum number of expenses to return."),
    offset: s.nonNegativeInteger("Number of expenses to skip for pagination."),
  },
  {
    optional: [
      "group_id",
      "friend_id",
      "dated_after",
      "dated_before",
      "updated_after",
      "updated_before",
      "limit",
      "offset",
    ],
  },
);

const getExpenseInputSchema = s.requiredObject("Input parameters for fetching a single Splitwise expense.", {
  id: expenseIdSchema,
});

const createExpenseInputSchema = s.object(
  "Input parameters for creating a Splitwise expense.",
  {
    cost: costSchema,
    description: s.nonEmptyString("Short summary of the expense."),
    details: s.string("Optional long-form notes or details for the expense."),
    date: s.nonEmptyString("ISO 8601 date-time string for when the expense occurred."),
    repeat_interval: repeatIntervalSchema,
    currency_code: s.nonEmptyString("Three-letter ISO 4217 currency code (for example `HKD` or `USD`)."),
    category_id: s.nonNegativeInteger("Numeric Splitwise category ID."),
    group_id: groupIdSchema,
    split_equally: s.boolean("Split the expense equally across all members of `group_id`."),
    payment: s.boolean("Set true to record a debt settlement payment instead of a regular expense."),
    users: s.array(
      "Explicit participant shares; automatically flattened to Splitwise `users__{i}__{field}` keys.",
      expenseUserShareSchema,
      { minItems: 1 },
    ),
  },
  {
    required: ["cost", "description"],
    optional: [
      "details",
      "date",
      "repeat_interval",
      "currency_code",
      "category_id",
      "group_id",
      "split_equally",
      "payment",
      "users",
    ],
    additionalProperties: true,
  },
);

const updateExpenseInputSchema = s.object(
  "Input parameters for updating an existing Splitwise expense.",
  {
    id: expenseIdSchema,
    cost: costSchema,
    description: s.nonEmptyString("Updated short summary of the expense."),
    details: s.string("Updated notes or details."),
    date: s.nonEmptyString("Updated ISO 8601 date-time string."),
    repeat_interval: repeatIntervalSchema,
    currency_code: s.nonEmptyString("Updated three-letter ISO 4217 currency code."),
    category_id: s.nonNegativeInteger("Updated numeric Splitwise category ID."),
    group_id: groupIdSchema,
    split_equally: s.boolean("Recompute equal split across group members."),
    payment: s.boolean("Whether this entry is a settlement payment."),
    users: s.array(
      "Replacement participant shares (overwrites all existing shares on the expense when supplied).",
      expenseUserShareSchema,
      { minItems: 1 },
    ),
  },
  {
    required: ["id"],
    optional: [
      "cost",
      "description",
      "details",
      "date",
      "repeat_interval",
      "currency_code",
      "category_id",
      "group_id",
      "split_equally",
      "payment",
      "users",
    ],
    additionalProperties: true,
  },
);

const deleteExpenseInputSchema = s.requiredObject("Input parameters for deleting a Splitwise expense.", {
  id: expenseIdSchema,
});

const undeleteExpenseInputSchema = s.requiredObject("Input parameters for restoring a deleted Splitwise expense.", {
  id: expenseIdSchema,
});

const getCommentsInputSchema = s.requiredObject("Input parameters for listing the comments on a Splitwise expense.", {
  expense_id: expenseIdSchema,
});

const createCommentInputSchema = s.requiredObject("Input parameters for commenting on a Splitwise expense.", {
  expense_id: expenseIdSchema,
  content: s.nonEmptyString("Plain-text comment to post on the expense."),
});

const userOutputSchema = s.looseRequiredObject("Response envelope containing the authenticated Splitwise user.", {
  user: rawObjectSchema,
});

const groupsOutputSchema = s.looseRequiredObject("Response envelope containing Splitwise groups.", {
  groups: rawObjectArraySchema,
});

const groupOutputSchema = s.looseRequiredObject("Response envelope containing a single Splitwise group.", {
  group: rawObjectSchema,
});

const friendsOutputSchema = s.looseRequiredObject("Response envelope containing Splitwise friends and balances.", {
  friends: rawObjectArraySchema,
});

const expensesOutputSchema = s.looseRequiredObject("Response envelope containing Splitwise expenses.", {
  expenses: rawObjectArraySchema,
});

const expenseOutputSchema = s.looseRequiredObject("Response envelope containing a single Splitwise expense.", {
  expense: rawObjectSchema,
});

const deleteExpenseOutputSchema = s.looseRequiredObject("Response envelope returned when deleting an expense.", {
  success: s.boolean("Whether Splitwise soft-deleted the expense."),
});

const undeleteExpenseOutputSchema = s.looseRequiredObject("Response envelope returned when restoring an expense.", {
  success: s.boolean("Whether Splitwise restored the expense."),
});

const commentsOutputSchema = s.looseRequiredObject("Response envelope containing the comments on an expense.", {
  comments: rawObjectArraySchema,
});

const commentOutputSchema = s.looseRequiredObject("Response envelope containing the created comment.", {
  comment: rawObjectSchema,
});

const mainDataOutputSchema = s.looseObject(
  "Bootstrap payload containing the authenticated user, groups, friends, expenses, notifications, and feature metadata.",
);

const currenciesOutputSchema = s.looseRequiredObject("Response envelope containing supported Splitwise currencies.", {
  currencies: rawObjectArraySchema,
});

const categoriesOutputSchema = s.looseRequiredObject("Response envelope containing supported Splitwise categories.", {
  categories: rawObjectArraySchema,
});

const exchangeRatesOutputSchema = s.looseObject("Response envelope containing Splitwise currency exchange rates.");

const splitwiseActions: ActionDefinition[] = [
  defineProviderAction(service, {
    name: "get_current_user",
    operationType: "read",
    description: "Get the currently authenticated Splitwise user profile, ID, and default currency.",
    inputSchema: noInputSchema,
    outputSchema: userOutputSchema,
  }),
  defineProviderAction(service, {
    name: "get_main_data",
    operationType: "read",
    description:
      "Bootstrap Splitwise dashboard state in a single call (user, groups, friends, recent expenses, notifications, and metadata).",
    inputSchema: noInputSchema,
    outputSchema: mainDataOutputSchema,
  }),
  defineProviderAction(service, {
    name: "get_groups",
    operationType: "read",
    description: "List all Splitwise groups the current user belongs to, including members and balances.",
    inputSchema: noInputSchema,
    outputSchema: groupsOutputSchema,
  }),
  defineProviderAction(service, {
    name: "get_group",
    operationType: "read",
    description: "Get full details for a single Splitwise group by ID, including simplified debts and members.",
    inputSchema: getGroupInputSchema,
    outputSchema: groupOutputSchema,
  }),
  defineProviderAction(service, {
    name: "get_friends",
    operationType: "read",
    description: "List the current user's Splitwise friends along with their balances.",
    inputSchema: noInputSchema,
    outputSchema: friendsOutputSchema,
  }),
  defineProviderAction(service, {
    name: "get_expenses",
    operationType: "read",
    description:
      "List Splitwise expenses with optional filters (`updated_after`, `dated_after`, `group_id`, `friend_id`, `limit`, `offset`).",
    inputSchema: getExpensesInputSchema,
    outputSchema: expensesOutputSchema,
  }),
  defineProviderAction(service, {
    name: "get_expense",
    operationType: "read",
    description: "Get full details for a single Splitwise expense by ID, including per-user paid and owed shares.",
    inputSchema: getExpenseInputSchema,
    outputSchema: expenseOutputSchema,
  }),
  defineProviderAction(service, {
    name: "get_currencies",
    operationType: "read",
    description: "List all currency codes and symbols supported by Splitwise.",
    inputSchema: noInputSchema,
    outputSchema: currenciesOutputSchema,
  }),
  defineProviderAction(service, {
    name: "get_categories",
    operationType: "read",
    description: "List Splitwise expense categories and subcategories with their numeric IDs.",
    inputSchema: noInputSchema,
    outputSchema: categoriesOutputSchema,
  }),
  defineProviderAction(service, {
    name: "get_exchange_rates",
    operationType: "read",
    description: "Get current Splitwise currency exchange rates.",
    inputSchema: noInputSchema,
    outputSchema: exchangeRatesOutputSchema,
  }),
  defineProviderAction(service, {
    name: "create_expense",
    operationType: "write",
    description: "Create a new Splitwise expense with equal group splitting or explicit per-user paid/owed shares.",
    inputSchema: createExpenseInputSchema,
    outputSchema: expensesOutputSchema,
  }),
  defineProviderAction(service, {
    name: "update_expense",
    operationType: "write",
    description: "Update fields or participant shares on an existing Splitwise expense by ID.",
    inputSchema: updateExpenseInputSchema,
    outputSchema: expensesOutputSchema,
  }),
  defineProviderAction(service, {
    name: "delete_expense",
    operationType: "write",
    description: "Soft-delete a Splitwise expense by ID.",
    inputSchema: deleteExpenseInputSchema,
    outputSchema: deleteExpenseOutputSchema,
  }),
  defineProviderAction(service, {
    name: "undelete_expense",
    operationType: "write",
    description: "Restore a previously deleted Splitwise expense by ID.",
    inputSchema: undeleteExpenseInputSchema,
    outputSchema: undeleteExpenseOutputSchema,
  }),
  defineProviderAction(service, {
    name: "get_comments",
    operationType: "read",
    description: "List the comments on a Splitwise expense, including system-generated change notes.",
    inputSchema: getCommentsInputSchema,
    outputSchema: commentsOutputSchema,
  }),
  defineProviderAction(service, {
    name: "create_comment",
    operationType: "write",
    description: "Post a comment on a Splitwise expense, visible to everyone involved in it.",
    inputSchema: createCommentInputSchema,
    outputSchema: commentOutputSchema,
  }),
];

export const splitwiseDefinition: ProviderDefinition = {
  service,
  displayName: requestLabel,
  description:
    "Read and manage Splitwise users, groups, friends, and shared expenses via Splitwise web session cookies (free accounts, auto-CSRF) or a Splitwise Pro API key.",
  categories: ["Finance", "Productivity"],
  authTypes: ["custom_credential", "api_key"],
  auth: [
    {
      type: "custom_credential",
      label: "Web Session Cookie (Free / No Pro Required)",
      description:
        "Authenticate with your browser `_splitwise_session` cookie from https://secure.splitwise.com. Works on free accounts without Splitwise Pro; CSRF tokens for writes are fetched automatically.",
      fields: [
        {
          key: "sessionCookie",
          label: "Session Cookie",
          inputType: "password",
          required: true,
          secret: true,
          placeholder: "_splitwise_session=...",
          description:
            "Paste either the raw `_splitwise_session` cookie value or the full Cookie header from secure.splitwise.com.",
        },
      ],
      testAction: {
        actionName: "get_current_user",
        input: {},
      },
    },
    {
      type: "api_key",
      label: "API Key (Splitwise Pro)",
      placeholder: "Splitwise personal API key",
      description:
        "A Splitwise personal API key sent in the Authorization Bearer header. Requires an active Splitwise Pro subscription at https://secure.splitwise.com/apps.",
    },
  ],
  homepageUrl: "https://www.splitwise.com",
  actions: splitwiseActions,
};

function requirePositiveId(value: unknown, fieldName: string): string {
  const numeric = optionalInteger(value);
  if (numeric !== undefined && numeric >= 1) {
    return String(numeric);
  }
  const str = optionalString(value);
  if (str && /^[1-9]\d*$/u.test(str)) {
    return str;
  }
  throw providerInputError(`${fieldName} must be a positive integer.`);
}

function optionalNonNegativeIntString(value: unknown, fieldName: string): string | undefined {
  if (value === undefined) return undefined;
  const numeric = optionalInteger(value);
  if (numeric !== undefined && numeric >= 0) {
    return String(numeric);
  }
  throw providerInputError(`${fieldName} must be a non-negative integer.`);
}

function optionalPositiveIntString(value: unknown, fieldName: string): string | undefined {
  if (value === undefined) return undefined;
  const numeric = optionalInteger(value);
  if (numeric !== undefined && numeric >= 1) {
    return String(numeric);
  }
  throw providerInputError(`${fieldName} must be a positive integer.`);
}

function serializeDecimalAmount(value: unknown, fieldName: string, allowZero: boolean): string {
  if (typeof value === "number") {
    if (!Number.isFinite(value) || (allowZero ? value < 0 : value <= 0)) {
      throw providerInputError(`${fieldName} must be a ${allowZero ? "non-negative" : "positive"} number.`);
    }
    return value.toFixed(2);
  }
  const text = requiredInputString(value, fieldName);
  const parsed = Number(text);
  if (!Number.isFinite(parsed) || (allowZero ? parsed < 0 : parsed <= 0)) {
    throw providerInputError(`${fieldName} must be a ${allowZero ? "non-negative" : "positive"} decimal amount.`);
  }
  return text;
}

function buildExpenseMutationBody(
  input: Record<string, unknown>,
  options: { requireCoreFields: boolean },
): Record<string, unknown> {
  const body: Record<string, unknown> = {};

  for (const [key, value] of Object.entries(input)) {
    if (key === "id" || key === "users" || value === undefined) continue;
    if (key === "cost") {
      body.cost = serializeDecimalAmount(value, "cost", false);
      continue;
    }
    if (key === "description") {
      body.description = requiredInputString(value, "description");
      continue;
    }
    if (key === "group_id" || key === "category_id") {
      const numeric = optionalInteger(value);
      if (numeric === undefined || numeric < 0) {
        throw providerInputError(`${key} must be a non-negative integer.`);
      }
      body[key] = numeric;
      continue;
    }
    if (key === "split_equally" || key === "payment") {
      const flag = optionalBoolean(value);
      if (flag === undefined) {
        throw providerInputError(`${key} must be a boolean.`);
      }
      body[key] = flag;
      continue;
    }
    body[key] = value;
  }

  if (options.requireCoreFields) {
    if (body.cost === undefined) throw providerInputError("cost is required.");
    if (body.description === undefined) throw providerInputError("description is required.");
  }

  if (input.users !== undefined) {
    if (!Array.isArray(input.users) || input.users.length === 0) {
      throw providerInputError("users must be a non-empty array.");
    }
    input.users.forEach((entry, index) => {
      const share = optionalRecord(entry) as SplitwiseExpenseUserInput | undefined;
      if (!share) {
        throw providerInputError(`users[${index}] must be an object.`);
      }
      const prefix = `users__${index}__`;
      if (share.user_id !== undefined) {
        body[`${prefix}user_id`] = Number(requirePositiveId(share.user_id, `users[${index}].user_id`));
      }
      if (share.first_name !== undefined) {
        body[`${prefix}first_name`] = requiredInputString(share.first_name, `users[${index}].first_name`);
      }
      if (share.last_name !== undefined) {
        body[`${prefix}last_name`] = String(share.last_name);
      }
      if (share.email !== undefined) {
        body[`${prefix}email`] = requiredInputString(share.email, `users[${index}].email`);
      }
      if (share.paid_share !== undefined) {
        body[`${prefix}paid_share`] = serializeDecimalAmount(share.paid_share, `users[${index}].paid_share`, true);
      }
      if (share.owed_share !== undefined) {
        body[`${prefix}owed_share`] = serializeDecimalAmount(share.owed_share, `users[${index}].owed_share`, true);
      }
    });
  }

  return body;
}

function extractSplitwiseErrorsMessage(errors: unknown): string | undefined {
  if (typeof errors === "string") {
    return errors.trim() || undefined;
  }
  if (Array.isArray(errors)) {
    const parts = errors
      .map((item) => optionalScalarString(item)?.trim())
      .filter((item): item is string => Boolean(item));
    return parts.length > 0 ? parts.join("; ") : undefined;
  }
  const record = optionalRecord(errors);
  if (!record) return undefined;
  const entries = Object.entries(record);
  if (entries.length === 0) return undefined;
  const parts: string[] = [];
  for (const [field, value] of entries) {
    const detail = extractSplitwiseErrorsMessage(value);
    if (detail) {
      parts.push(field === "base" ? detail : `${field}: ${detail}`);
    }
  }
  return parts.length > 0 ? parts.join("; ") : undefined;
}

function assertSplitwisePayloadSucceeded(
  payload: unknown,
  options?: { checkSuccessFlag?: boolean },
): Record<string, unknown> {
  const record = requiredResponseRecord(payload, `${requestLabel} response`);
  const errorMessage = optionalString(record.error) ?? extractSplitwiseErrorsMessage(record.errors);
  if (errorMessage) {
    throw new ProviderRequestError(400, `${requestLabel} rejected request: ${errorMessage}`, {
      errors: record.errors ?? record.error,
    });
  }
  // Splitwise documents HTTP 200 as inconclusive here: only `success: true` means the change was applied.
  if (options?.checkSuccessFlag && record.success !== true) {
    throw new ProviderRequestError(400, `${requestLabel} operation did not succeed`, {
      success: record.success,
      errors: record.errors,
    });
  }
  return record;
}

async function readSplitwiseError(
  response: Response,
  signal?: AbortSignal,
  authMode?: SplitwiseAuth["mode"],
): Promise<ProviderRequestError> {
  const text = await readProviderErrorTextBody(response, `${requestLabel} error response`, signal);
  let parsed: Record<string, unknown> | undefined;
  try {
    parsed = optionalRecord(JSON.parse(text));
  } catch {
    parsed = undefined;
  }
  const baseMessage =
    optionalString(parsed?.error) ??
    extractSplitwiseErrorsMessage(parsed?.errors) ??
    (text.trim() || `${requestLabel} request failed with HTTP ${response.status}`);
  const message =
    authMode === "session_cookie" && response.status === 401
      ? `${baseMessage} (Splitwise session cookie expired or invalid — update _splitwise_session in open-connector.)`
      : baseMessage;
  const details = withRetryAfterSeconds(
    response,
    compactObject({
      status: response.status,
      error: parsed?.error,
      errors: parsed?.errors,
      authMode,
    }),
  );
  return new ProviderRequestError(response.status, message, details);
}

function splitwiseRequest(input: SplitwiseRequestInput, context: SplitwiseProviderContext): Promise<unknown> {
  return runProviderRequest({ signal: context.signal, label: requestLabel }, async (signal) => {
    const url = new URL(`${splitwiseApiBaseUrl}${input.path}`);
    if (input.query) {
      setSearchParams(url, input.query);
    }
    const method = input.method ?? "GET";
    const serializedBody = input.body === undefined ? undefined : JSON.stringify(input.body);

    const execute = async (forceRefreshCsrf: boolean): Promise<{ response: Response; usedCachedCsrf: boolean }> => {
      const headers = new Headers({
        "accept": "application/json",
        "user-agent": providerUserAgent,
      });
      let usedCachedCsrf = false;

      if (context.auth.mode === "api_key") {
        headers.set("authorization", `Bearer ${context.auth.apiKey}`);
      } else {
        headers.set("cookie", context.auth.cookieHeader);
        headers.set("x-requested-with", "XMLHttpRequest");
        if (method !== "GET") {
          const csrf = await fetchSplitwiseCsrfToken(
            context.auth.cookieHeader,
            context.fetcher,
            signal,
            forceRefreshCsrf,
          );
          usedCachedCsrf = csrf.fromCache;
          headers.set("x-csrf-token", csrf.token);
          headers.set("origin", splitwiseWebOrigin);
          headers.set("referer", `${splitwiseWebOrigin}/`);
        }
      }

      if (serializedBody !== undefined) {
        headers.set("content-type", "application/json");
      }

      const response = await context.fetcher(url, {
        method,
        headers,
        body: serializedBody,
        signal,
      });
      return { response, usedCachedCsrf };
    };

    let { response, usedCachedCsrf } = await execute(false);
    if (
      context.auth.mode === "session_cookie" &&
      method !== "GET" &&
      usedCachedCsrf &&
      (response.status === 403 || response.status === 422)
    ) {
      await response.body?.cancel().catch(() => undefined);
      splitwiseCsrfCache.delete(context.auth.cookieHeader);
      ({ response } = await execute(true));
    }

    if (!response.ok) {
      if (context.auth.mode === "session_cookie" && response.status === 401) {
        splitwiseCsrfCache.delete(context.auth.cookieHeader);
      }
      throw await readSplitwiseError(response, signal, context.auth.mode);
    }
    return readProviderJsonBody(response, {
      emptyBody: {},
      invalidJsonMessage: `${requestLabel} returned malformed JSON`,
    });
  });
}

const splitwiseExecutors: ProviderExecutors = defineProviderExecutors<SplitwiseProviderContext>({
  service,
  skipDnsValidation: true,
  async createContext(context: ExecutionContext, fetcher): Promise<SplitwiseProviderContext> {
    const auth = resolveSplitwiseAuth(await context.getCredential(service));
    const providerContext: SplitwiseProviderContext = {
      auth,
      fetcher,
      signal: context.signal,
    };
    if (context.transitFiles) {
      providerContext.transitFiles = context.transitFiles;
    }
    return providerContext;
  },
  handlers: {
    async get_current_user(_input, context) {
      return assertSplitwisePayloadSucceeded(await splitwiseRequest({ path: "/get_current_user" }, context));
    },
    async get_main_data(_input, context) {
      return assertSplitwisePayloadSucceeded(await splitwiseRequest({ path: "/get_main_data" }, context));
    },
    async get_groups(_input, context) {
      return assertSplitwisePayloadSucceeded(await splitwiseRequest({ path: "/get_groups" }, context));
    },
    async get_group(input, context) {
      const id = encodeNonDotPathSegment(requirePositiveId(input.id, "id"));
      return assertSplitwisePayloadSucceeded(await splitwiseRequest({ path: `/get_group/${id}` }, context));
    },
    async get_friends(_input, context) {
      return assertSplitwisePayloadSucceeded(await splitwiseRequest({ path: "/get_friends" }, context));
    },
    async get_expenses(input, context) {
      const query: Record<string, string | undefined> = {
        group_id: optionalNonNegativeIntString(input.group_id, "group_id"),
        friend_id: optionalPositiveIntString(input.friend_id, "friend_id"),
        dated_after: optionalString(input.dated_after),
        dated_before: optionalString(input.dated_before),
        updated_after: optionalString(input.updated_after),
        updated_before: optionalString(input.updated_before),
        limit: optionalPositiveIntString(input.limit, "limit"),
        offset: optionalNonNegativeIntString(input.offset, "offset"),
      };
      return assertSplitwisePayloadSucceeded(await splitwiseRequest({ path: "/get_expenses", query }, context));
    },
    async get_expense(input, context) {
      const id = encodeNonDotPathSegment(requirePositiveId(input.id, "id"));
      return assertSplitwisePayloadSucceeded(await splitwiseRequest({ path: `/get_expense/${id}` }, context));
    },
    async get_currencies(_input, context) {
      return assertSplitwisePayloadSucceeded(await splitwiseRequest({ path: "/get_currencies" }, context));
    },
    async get_categories(_input, context) {
      return assertSplitwisePayloadSucceeded(await splitwiseRequest({ path: "/get_categories" }, context));
    },
    async get_exchange_rates(_input, context) {
      return assertSplitwisePayloadSucceeded(await splitwiseRequest({ path: "/get_exchange_rates" }, context));
    },
    async create_expense(input, context) {
      const body = buildExpenseMutationBody(input, { requireCoreFields: true });
      return assertSplitwisePayloadSucceeded(
        await splitwiseRequest({ path: "/create_expense", method: "POST", body }, context),
      );
    },
    async update_expense(input, context) {
      const id = encodeNonDotPathSegment(requirePositiveId(input.id, "id"));
      const body = buildExpenseMutationBody(input, { requireCoreFields: false });
      return assertSplitwisePayloadSucceeded(
        await splitwiseRequest({ path: `/update_expense/${id}`, method: "POST", body }, context),
      );
    },
    async delete_expense(input, context) {
      const id = encodeNonDotPathSegment(requirePositiveId(input.id, "id"));
      return assertSplitwisePayloadSucceeded(
        await splitwiseRequest({ path: `/delete_expense/${id}`, method: "POST" }, context),
        { checkSuccessFlag: true },
      );
    },
    async undelete_expense(input, context) {
      const id = encodeNonDotPathSegment(requirePositiveId(input.id, "id"));
      return assertSplitwisePayloadSucceeded(
        await splitwiseRequest({ path: `/undelete_expense/${id}`, method: "POST" }, context),
        { checkSuccessFlag: true },
      );
    },
    async get_comments(input, context) {
      const query = { expense_id: requirePositiveId(input.expense_id, "expense_id") };
      return assertSplitwisePayloadSucceeded(await splitwiseRequest({ path: "/get_comments", query }, context));
    },
    async create_comment(input, context) {
      const body = {
        expense_id: Number(requirePositiveId(input.expense_id, "expense_id")),
        content: requiredInputString(input.content, "content"),
      };
      return assertSplitwisePayloadSucceeded(
        await splitwiseRequest({ path: "/create_comment", method: "POST", body }, context),
      );
    },
  },
});

const splitwiseProxy: ProviderProxyExecutor = defineProviderProxy({
  service,
  baseUrl: splitwiseApiBaseUrl,
  auth: { type: "none" },
  skipDnsValidation: true,
  sensitiveHeaders: ["authorization", "cookie", "x-csrf-token"],
  defaultHeaders: { accept: "application/json" },
  async customizeRequest({ context, method, headers, fetcher }) {
    const auth = resolveSplitwiseAuth(await context.getCredential(service));
    if (auth.mode === "api_key") {
      headers.set("authorization", `Bearer ${auth.apiKey}`);
      return;
    }
    headers.set("cookie", auth.cookieHeader);
    headers.set("x-requested-with", "XMLHttpRequest");
    const upperMethod = method.toUpperCase();
    if (upperMethod !== "GET" && upperMethod !== "HEAD") {
      const { token } = await fetchSplitwiseCsrfToken(auth.cookieHeader, fetcher, context.signal);
      headers.set("x-csrf-token", token);
      headers.set("origin", splitwiseWebOrigin);
      headers.set("referer", `${splitwiseWebOrigin}/`);
    }
  },
  readError: (response) => readSplitwiseError(response),
});

async function validateSplitwiseCredential(
  auth: SplitwiseAuth,
  fetcher: typeof fetch,
  signal?: AbortSignal,
): Promise<CredentialValidationResult> {
  const guardedFetcher = createProviderFetch({ fetch: fetcher, skipDnsValidation: true });
  const payload = assertSplitwisePayloadSucceeded(
    await splitwiseRequest({ path: "/get_current_user" }, { auth, fetcher: guardedFetcher, signal }),
  );
  const user = requiredResponseRecord(payload.user, `${requestLabel} current user`);
  const userId = optionalNumber(user.id) ?? optionalString(user.id);
  if (userId === undefined) {
    throw providerResponseError(`${requestLabel} get_current_user response is missing user.id`);
  }
  const nameParts = [optionalString(user.first_name), optionalString(user.last_name)].filter((part): part is string =>
    Boolean(part),
  );
  const displayName = nameParts.join(" ") || optionalString(user.email) || `Splitwise User ${userId}`;
  return {
    profile: compactObject({
      accountId: String(userId),
      displayName,
      email: optionalString(user.email),
    }),
    metadata: compactObject({
      validationEndpoint: "/get_current_user",
      defaultCurrency: optionalString(user.default_currency),
      locale: optionalString(user.locale),
      authMode: auth.mode === "session_cookie" ? "session_cookie" : undefined,
    }),
  };
}

const splitwiseCredentialValidators: CredentialValidators = {
  async apiKey(input, { fetcher, signal }): Promise<CredentialValidationResult> {
    return validateSplitwiseCredential({ mode: "api_key", apiKey: input.apiKey }, fetcher, signal);
  },
  async customCredential(input, { fetcher, signal }): Promise<CredentialValidationResult> {
    const cookieHeader = normalizeSplitwiseSessionCookie(input.values.sessionCookie);
    return validateSplitwiseCredential({ mode: "session_cookie", cookieHeader }, fetcher, signal);
  },
};

export const splitwise: CustomProvider = {
  definition: splitwiseDefinition,
  load: async () => ({
    executors: splitwiseExecutors,
    proxy: splitwiseProxy,
    credentialValidators: splitwiseCredentialValidators,
  }),
};
