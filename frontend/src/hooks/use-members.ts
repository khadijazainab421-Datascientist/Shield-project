"use client";

import { useMemo } from "react";
import { organizationsApi } from "@/lib/api/organizations";
import type { MemberOut, Page } from "@/lib/api/types";
import { useAsync } from "./use-async";

/** How many members are read to name the people behind an identifier. */
const MEMBER_LOOKUP_SIZE = 100;

/** The organization's members, by user id, to name the actor of an event. */
export function useMemberIndex(enabled: boolean) {
  const members = useAsync<Page<MemberOut>>(
    (signal) => organizationsApi.members({ limit: MEMBER_LOOKUP_SIZE, offset: 0 }, signal),
    [],
    enabled,
  );
  const index = useMemo(
    () => new Map((members.data?.items ?? []).map((member) => [member.user_id, member])),
    [members.data],
  );
  return { ...members, index };
}
