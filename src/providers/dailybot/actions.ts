import type { ActionDefinition, JsonSchema } from "../../core/types.ts";

import { s } from "../../core/json-schema.ts";
import { defineProviderAction } from "../../core/provider-definition.ts";

const service = "dailybot";
const rawObject = s.looseObject("The raw Dailybot object returned by the API.");
const emptyInput = s.actionInput({}, [], "The input payload for this action.");
const count = s.nonNegativeInteger("Total number of results available.");
const userUuid = s.nonEmptyString("The Dailybot user UUID.");
const teamId = s.nonEmptyString("The Dailybot team identifier.");
const limit = s.integer({ minimum: 1, maximum: 250, description: "Number of results to return." });
const offset = s.nonNegativeInteger("Pagination offset for the result set.");
const checkinUuid = s.uuid("The Dailybot check-in UUID, returned as `id` by list_checkins.");
const page = s.positiveInteger("Page number, starting at 1.");
const pageSize = s.integer({ minimum: 1, maximum: 200, description: "Number of results per page. Defaults to 50." });
const search = s.string({ minLength: 1, maxLength: 256, description: "Case-insensitive search text." });

const organization = s.looseRequiredObject("Dailybot organization.", {
  id: s.string("The Dailybot organization identifier."),
  name: s.string("The organization name."),
});
const profile = s.looseRequiredObject("Authenticated Dailybot user context.", {
  id: s.string("The authenticated user identifier."),
  email: s.email("The authenticated user email address."),
});
const user = s.looseRequiredObject("Dailybot user.", {
  uuid: s.string("The Dailybot user UUID."),
  email: s.email("The user email address."),
});
const team = s.looseRequiredObject("Dailybot team.", {
  id: s.string("The Dailybot team identifier."),
  name: s.string("The team name."),
});
const member = s.looseRequiredObject("Dailybot team member.", {
  uuid: s.string("The team member's user UUID."),
});
const checkin = s.looseRequiredObject("Dailybot check-in.", {
  id: s.string("The check-in UUID."),
  name: s.string("The check-in name."),
});
const checkinQuestion = s.looseRequiredObject("Dailybot check-in question.", {
  uuid: s.string("The question UUID to send back when submitting a response."),
  index: s.integer("The zero-based question position."),
  question: s.string("The full question text, which may contain unrendered template variables."),
});
const checkinDetail = s.looseRequiredObject("Dailybot check-in configuration.", {
  id: s.string("The check-in UUID."),
  name: s.string("The check-in name."),
  questions: s.array(checkinQuestion, { description: "The check-in questions in order." }),
});
const checkinResponse = s.looseRequiredObject("One participant's check-in response.", {
  uuid: s.string("The response UUID."),
  responses: s.array(rawObject, {
    description: "The answers. Dailybot identifies each one by question text, not by question UUID.",
  }),
});
const checkinAnswer = s.object(
  {
    uuid: s.uuid("The question UUID from get_checkin."),
    index: s.nonNegativeInteger("The zero-based question index from get_checkin."),
    response: s.anyOf("The answer, matching the question type.", [
      s.nonEmptyString("A text or choice answer."),
      s.number("A numeric answer."),
      s.boolean("A yes or no answer."),
    ]),
  },
  { required: ["uuid", "index", "response"], description: "The answer to one check-in question." },
);

function output(properties: Record<string, JsonSchema>, description: string): JsonSchema {
  return s.actionOutput(properties, description);
}

export const dailybotActions: ActionDefinition[] = [
  defineProviderAction(service, {
    name: "get_me",
    operationType: "read",
    description: "Get the authenticated Dailybot user context and linked organization.",
    inputSchema: emptyInput,
    outputSchema: output({ profile }, "The authenticated user context returned by Dailybot."),
  }),
  defineProviderAction(service, {
    name: "get_organization",
    operationType: "read",
    description: "Get the Dailybot organization details for the authenticated API key.",
    inputSchema: emptyInput,
    outputSchema: output({ organization }, "The organization details returned by Dailybot."),
  }),
  defineProviderAction(service, {
    name: "list_users",
    operationType: "read",
    description: "List users in the authenticated Dailybot organization.",
    inputSchema: s.object(
      {
        is_active: s.boolean("Filter users by active status."),
        role: s.stringEnum(["admin", "member"], { description: "Filter users by role." }),
        limit,
        offset,
      },
      { optional: ["is_active", "role", "limit", "offset"], description: "The input payload for this action." },
    ),
    outputSchema: output(
      { count, users: s.array(user, { description: "The users returned by Dailybot." }) },
      "The paginated user list returned by Dailybot.",
    ),
  }),
  defineProviderAction(service, {
    name: "get_user",
    operationType: "read",
    description: "Get a specific user from the authenticated Dailybot organization.",
    inputSchema: s.actionInput({ user_uuid: userUuid }, ["user_uuid"]),
    outputSchema: output({ user }, "The user details returned by Dailybot."),
  }),
  defineProviderAction(service, {
    name: "list_teams",
    operationType: "read",
    description: "List teams in the authenticated Dailybot organization.",
    inputSchema: s.object({ limit, offset }, { optional: ["limit", "offset"], description: "The input payload." }),
    outputSchema: output(
      { count, teams: s.array(team, { description: "The teams returned by Dailybot." }) },
      "The paginated team list returned by Dailybot.",
    ),
  }),
  defineProviderAction(service, {
    name: "get_team",
    operationType: "read",
    description: "Get a specific team from the authenticated Dailybot organization.",
    inputSchema: s.actionInput({ team_id: teamId }, ["team_id"]),
    outputSchema: output({ team }, "The team details returned by Dailybot."),
  }),
  defineProviderAction(service, {
    name: "list_team_members",
    operationType: "read",
    description: "List members of a specific Dailybot team.",
    inputSchema: s.actionInput({ team_id: teamId }, ["team_id"]),
    outputSchema: output(
      { count, members: s.array(member, { description: "The team members returned by Dailybot." }) },
      "The team member list returned by Dailybot.",
    ),
  }),
  defineProviderAction(service, {
    name: "send_message",
    operationType: "write",
    description: "Send a chat message to a Dailybot user, team, or channel.",
    inputSchema: s.actionInput(
      {
        target_type: s.stringEnum(["user", "team", "channel"], { description: "The recipient type." }),
        target_uuid: s.nonEmptyString("The recipient UUID for the message."),
        message: s.nonEmptyString("The message text to send."),
        platform: s.stringEnum(["slack", "msteams", "discord", "google_chat"], {
          description: "The chat platform to use for delivery.",
        }),
      },
      ["target_type", "target_uuid", "message"],
    ),
    outputSchema: output({ delivery: rawObject }, "The message delivery result returned by Dailybot."),
  }),
  defineProviderAction(service, {
    name: "send_email",
    operationType: "write",
    description: "Send an email notification through Dailybot.",
    inputSchema: s.actionInput(
      {
        user_uuid: userUuid,
        subject: s.nonEmptyString("The email subject line."),
        body: s.nonEmptyString("The email body, as plain text or HTML."),
      },
      ["user_uuid", "subject", "body"],
    ),
    outputSchema: output({ delivery: rawObject }, "The email delivery result returned by Dailybot."),
  }),
  defineProviderAction(service, {
    name: "open_conversation",
    operationType: "write",
    description: "Open a direct Dailybot conversation with a user.",
    inputSchema: s.object(
      {
        user_uuid: userUuid,
        initial_message: s.nonEmptyString("The optional first message to send with the conversation."),
      },
      { required: ["user_uuid"], optional: ["initial_message"], description: "The input payload." },
    ),
    outputSchema: output({ conversation: rawObject }, "The direct conversation result returned by Dailybot."),
  }),
  defineProviderAction(service, {
    name: "list_checkins",
    operationType: "read",
    description:
      "List Dailybot check-ins visible to the authenticated user. Set include_summary to see whether the user still owes a response (summary.current_user_due_on_date and summary.current_user_has_response).",
    inputSchema: s.object(
      {
        date: s.date("The date used for the summary and pending users, as YYYY-MM-DD. Defaults to today."),
        include_summary: s.boolean("Include the completion summary for the date."),
        include_pending_users: s.boolean("Include the users who have not responded for the date."),
        search,
        page,
        page_size: pageSize,
      },
      {
        optional: ["date", "include_summary", "include_pending_users", "search", "page", "page_size"],
        description: "The input payload.",
      },
    ),
    outputSchema: output(
      { count, checkins: s.array(checkin, { description: "The check-ins returned by Dailybot." }) },
      "The paginated check-in list returned by Dailybot.",
    ),
  }),
  defineProviderAction(service, {
    name: "get_checkin",
    operationType: "read",
    description: "Get a Dailybot check-in with its schedule, participants, and questions.",
    inputSchema: s.actionInput({ checkin_uuid: checkinUuid }, ["checkin_uuid"]),
    outputSchema: output({ checkin: checkinDetail }, "The check-in details returned by Dailybot."),
  }),
  defineProviderAction(service, {
    name: "list_checkin_responses",
    operationType: "read",
    description: "List responses to a Dailybot check-in, from all visible participants. Defaults to today.",
    inputSchema: s.object(
      {
        checkin_uuid: checkinUuid,
        start_date: s.date("Inclusive start date, as YYYY-MM-DD. Defaults to today."),
        end_date: s.date("Inclusive end date, as YYYY-MM-DD. Defaults to today."),
        user_uuid: s.uuid(
          "Return only this user's responses. A caller with the member role always gets their own responses instead.",
        ),
        search,
        page,
        page_size: pageSize,
      },
      {
        optional: ["start_date", "end_date", "user_uuid", "search", "page", "page_size"],
        description: "The input payload.",
      },
    ),
    outputSchema: output(
      { count, responses: s.array(checkinResponse, { description: "The responses returned by Dailybot." }) },
      "The paginated check-in response list returned by Dailybot.",
    ),
  }),
  defineProviderAction(service, {
    name: "submit_checkin_response",
    operationType: "write",
    description:
      "Submit the authenticated user's response to a Dailybot check-in. The response is visible to the team and posted to the check-in's report channels.",
    inputSchema: s.object(
      {
        checkin_uuid: checkinUuid,
        responses: s.array(checkinAnswer, { minItems: 1, description: "The answers, one for each question." }),
        response_date: s.date("The date the response is for, as YYYY-MM-DD. Defaults to today."),
      },
      { optional: ["response_date"], description: "The input payload." },
    ),
    outputSchema: output({ response: rawObject }, "The submission result returned by Dailybot."),
  }),
];
