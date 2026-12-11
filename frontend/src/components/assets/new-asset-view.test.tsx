import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it } from "vitest";
import { NewAssetView } from "@/components/assets/new-asset-view";
import { jsonResponse, mockApi, requests, requestsTo } from "@/test/api-mock";
import { ASSET_ID, makeAsset } from "@/test/fixtures";
import { router, setLocation } from "@/test/navigation-state";
import { signInAs, signOut, toastCalls } from "@/test/session-state";

const ATTESTATION = /I confirm that my organization owns this hostname/;

function mockCreate() {
  mockApi((request) =>
    request.path === "/api/v1/assets" && request.method === "POST"
      ? jsonResponse(makeAsset({ hostname: "shop.example.com" }), 201)
      : undefined,
  );
}

beforeEach(() => {
  setLocation("/assets/new");
  toastCalls.length = 0;
  document.cookie = "cybershield_csrf=csrf-token; path=/";
});

describe("the page that adds an asset", () => {
  it("asks a visitor without a session to sign in", async () => {
    signOut();
    mockApi(() => undefined);

    render(<NewAssetView />);

    expect(await screen.findByText("Sign in to continue")).toBeInTheDocument();
    expect(requests).toHaveLength(0);
  });

  it("does not offer the form to a role without asset.create", async () => {
    signInAs("viewer");
    mockApi(() => undefined);

    render(<NewAssetView />);

    expect(await screen.findByText("Your role cannot add assets")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Back to assets" })).toHaveAttribute("href", "/assets");
    expect(screen.queryByLabelText("Hostname")).not.toBeInTheDocument();
    expect(requests).toHaveLength(0);
  });

  it("opens the page of the new asset once it is added", async () => {
    const user = userEvent.setup();
    signInAs("analyst");
    mockCreate();

    render(<NewAssetView />);
    expect(screen.getByRole("link", { name: "Assets" })).toHaveAttribute("href", "/assets");
    await user.type(screen.getByLabelText("Hostname"), "shop.example.com");
    await user.click(screen.getByRole("checkbox", { name: ATTESTATION }));
    await user.click(screen.getByRole("button", { name: "Add asset" }));

    await waitFor(() => expect(router.push).toHaveBeenCalledWith(`/assets/${ASSET_ID}`));
    expect(requestsTo("/api/v1/assets", "POST")).toHaveLength(1);
    expect(toastCalls[0]).toMatchObject({
      tone: "success",
      title: "Asset added",
      description: "shop.example.com is pending ownership verification.",
    });
  });

  it("goes back to the assets page when the form is cancelled", async () => {
    const user = userEvent.setup();
    signInAs("analyst");
    mockCreate();

    render(<NewAssetView />);
    await user.click(screen.getByRole("button", { name: "Cancel" }));

    expect(router.push).toHaveBeenCalledWith("/assets");
    expect(requests).toHaveLength(0);
  });
});
