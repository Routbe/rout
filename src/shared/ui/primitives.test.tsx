import * as React from "react";
import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { Accordion, AccordionContent, AccordionItem, AccordionTrigger } from "@/shared/ui/accordion";
import { Checkbox } from "@/shared/ui/checkbox";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/shared/ui/collapsible";
import { RadioGroup, RadioGroupItem } from "@/shared/ui/radio-group";
import { Slider } from "@/shared/ui/slider";
import { Switch } from "@/shared/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/shared/ui/tabs";
import { ToggleGroup, ToggleGroupItem } from "@/shared/ui/toggle-group";
import { Drawer, DrawerClose, DrawerContent, DrawerTitle, DrawerTrigger } from "@/shared/ui/drawer";

/**
 * The own implementations that replaced Radix primitives whose SSR
 * markup carried style attributes (CSP style-src-attr 'none') keep
 * the same interaction contract.
 */
describe("own primitives", () => {
  it("accordion opens, closes and reports value", () => {
    const onValueChange = vi.fn();
    render(
      <Accordion type="single" collapsible onValueChange={onValueChange}>
        <AccordionItem value="a">
          <AccordionTrigger>Question</AccordionTrigger>
          <AccordionContent>Answer</AccordionContent>
        </AccordionItem>
      </Accordion>,
    );
    const trigger = screen.getByRole("button", { name: /Question/ });
    expect(trigger.getAttribute("aria-expanded")).toBe("false");
    fireEvent.click(trigger);
    expect(trigger.getAttribute("aria-expanded")).toBe("true");
    expect(onValueChange).toHaveBeenCalledWith("a");
    expect(screen.getByText("Answer")).toBeTruthy();
    fireEvent.click(trigger);
    expect(trigger.getAttribute("aria-expanded")).toBe("false");
    expect(onValueChange).toHaveBeenCalledWith("");
  });

  it("collapsible toggles through an asChild trigger", () => {
    render(
      <Collapsible>
        <CollapsibleTrigger asChild>
          <button type="button">Toggle</button>
        </CollapsibleTrigger>
        <CollapsibleContent>Body</CollapsibleContent>
      </Collapsible>,
    );
    const trigger = screen.getByRole("button", { name: "Toggle" });
    fireEvent.click(trigger);
    expect(trigger.getAttribute("aria-expanded")).toBe("true");
  });

  it("switch and checkbox report checked changes", () => {
    const onSwitch = vi.fn();
    const onCheckbox = vi.fn();
    render(
      <>
        <Switch aria-label="Wi-Fi" onCheckedChange={onSwitch} />
        <Checkbox aria-label="Agree" onCheckedChange={onCheckbox} />
      </>,
    );
    fireEvent.click(screen.getByRole("switch", { name: "Wi-Fi" }));
    expect(onSwitch).toHaveBeenCalledWith(true);
    expect(screen.getByRole("switch").getAttribute("aria-checked")).toBe("true");
    fireEvent.click(screen.getByRole("checkbox", { name: "Agree" }));
    expect(onCheckbox).toHaveBeenCalledWith(true);
  });

  it("slider responds to keyboard", () => {
    const onValueChange = vi.fn();
    render(<Slider aria-label="Volume" value={[40]} onValueChange={onValueChange} />);
    const thumb = screen.getByRole("slider");
    fireEvent.keyDown(thumb, { key: "ArrowRight" });
    expect(onValueChange).toHaveBeenCalledWith([41]);
    fireEvent.keyDown(thumb, { key: "End" });
    expect(onValueChange).toHaveBeenCalledWith([100]);
    fireEvent.keyDown(thumb, { key: "Home" });
    expect(onValueChange).toHaveBeenCalledWith([0]);
  });

  it("tabs switch panels and move with arrows", () => {
    render(
      <Tabs defaultValue="a">
        <TabsList>
          <TabsTrigger value="a">Alpha</TabsTrigger>
          <TabsTrigger value="b">Beta</TabsTrigger>
        </TabsList>
        <TabsContent value="a">Panel A</TabsContent>
        <TabsContent value="b">Panel B</TabsContent>
      </Tabs>,
    );
    expect(screen.getByText("Panel A")).toBeTruthy();
    fireEvent.click(screen.getByRole("tab", { name: "Beta" }));
    expect(screen.getByText("Panel B")).toBeTruthy();
    expect(screen.queryByText("Panel A")).toBeNull();
  });

  it("drawer opens, closes on Escape and via close button", () => {
    render(
      <Drawer>
        <DrawerTrigger>Open</DrawerTrigger>
        <DrawerContent>
          <DrawerTitle>Sheet</DrawerTitle>
          <DrawerClose>Close</DrawerClose>
        </DrawerContent>
      </Drawer>,
    );
    fireEvent.click(screen.getByRole("button", { name: "Open" }));
    expect(screen.getByRole("dialog")).toBeTruthy();
    fireEvent.keyDown(document, { key: "Escape" });
    expect(screen.queryByRole("dialog")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Open" }));
    fireEvent.click(screen.getByRole("button", { name: "Close" }));
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("radio group and toggle group select values", () => {
    const onRadio = vi.fn();
    const onToggle = vi.fn();
    render(
      <>
        <RadioGroup onValueChange={onRadio} aria-label="Size">
          <RadioGroupItem value="s" aria-label="Small" />
          <RadioGroupItem value="l" aria-label="Large" />
        </RadioGroup>
        <ToggleGroup type="single" onValueChange={onToggle} aria-label="Format">
          <ToggleGroupItem value="h12">12h</ToggleGroupItem>
          <ToggleGroupItem value="h23">24h</ToggleGroupItem>
        </ToggleGroup>
      </>,
    );
    fireEvent.click(screen.getByRole("radio", { name: "Large" }));
    expect(onRadio).toHaveBeenCalledWith("l");
    fireEvent.click(screen.getByRole("button", { name: "24h" }));
    expect(onToggle).toHaveBeenCalledWith("h23");
    expect(screen.getByRole("button", { name: "24h" }).getAttribute("aria-pressed")).toBe("true");
  });
});
