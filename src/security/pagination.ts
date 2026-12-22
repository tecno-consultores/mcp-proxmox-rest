// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

export const MAX_PAGINATION_LIMIT = 100;

export function normalizePagination(
  limit: number | undefined,
  offset: number | undefined
): { readonly limit: number; readonly offset: number } {
  const safeLimit =
    limit === undefined ? 50 : Math.min(Math.max(1, Math.trunc(limit)), MAX_PAGINATION_LIMIT);
  const safeOffset = offset === undefined ? 0 : Math.max(0, Math.trunc(offset));
  return { limit: safeLimit, offset: safeOffset };
}

export function paginateList<T>(
  items: readonly T[],
  limit?: number,
  offset?: number
): {
  readonly items: readonly T[];
  readonly total: number;
  readonly limit: number;
  readonly offset: number;
  readonly hasMore: boolean;
} {
  const page = normalizePagination(limit, offset);
  const slice = items.slice(page.offset, page.offset + page.limit);
  return {
    items: slice,
    total: items.length,
    limit: page.limit,
    offset: page.offset,
    hasMore: page.offset + slice.length < items.length,
  };
}
