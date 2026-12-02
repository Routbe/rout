/** A workspace host must still belong to that workspace when guest data is read. */
export function canReadBookingAsHost(input: {
  userId: string;
  hostUserId: unknown;
  workspaceId: unknown;
  workspaceAdmin: unknown;
  workspaceMember: unknown;
}): boolean {
  if (input.workspaceId) {
    return input.workspaceAdmin === true ||
      (input.hostUserId === input.userId && input.workspaceMember === true);
  }
  return input.hostUserId === input.userId;
}
