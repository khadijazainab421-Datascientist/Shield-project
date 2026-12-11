import { ApiError } from "@/lib/api/client";

/**
 * The error a detail page shows when the API answers 404. The API gives the
 * same answer for an item of another organization, so the message says both.
 */
export function notFoundError(what: string): ApiError {
  return new ApiError(404, {
    error: {
      code: "not_found",
      message: `This ${what} does not exist, or it belongs to another organization.`,
    },
  });
}
