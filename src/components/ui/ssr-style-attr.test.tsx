import * as React from "react";
import { renderToString } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { Accordion, AccordionContent, AccordionItem, AccordionTrigger } from "./accordion";
import { AspectRatio } from "./aspect-ratio";
import { Avatar, AvatarFallback } from "./avatar";
import { Checkbox } from "./checkbox";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "./collapsible";
import { Progress } from "./progress";
import { RadioGroup, RadioGroupItem } from "./radio-group";
import { ScrollArea } from "./scroll-area";
import { Separator } from "./separator";
import { Skeleton } from "./skeleton";
import { Slider } from "./slider";
import { Switch } from "./switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "./tabs";
import { Calendar } from "./calendar";
import { Carousel, CarouselContent, CarouselItem } from "./carousel";
import { Label } from "./label";
import { SidebarProvider } from "./sidebar";
import { Toggle } from "./toggle";
import { ToggleGroup, ToggleGroupItem } from "./toggle-group";

/**
 * CSP `style-src-attr 'none'` also refuses style attributes that
 * third-party primitives hardcode into SSR HTML (Radix accordion /
 * collapsible content variables, toast viewport, …). Every primitive
 * that can appear in server-rendered markup must render without a
 * style attribute; client-only portals are exempt because React
 * applies their styles through CSSOM.
 */
const CASES: Record<string, React.ReactElement> = {
  accordion: (
    <Accordion type="single" collapsible>
      <AccordionItem value="a">
        <AccordionTrigger>Question</AccordionTrigger>
        <AccordionContent>Answer</AccordionContent>
      </AccordionItem>
    </Accordion>
  ),
  aspectRatio: (
    <AspectRatio ratio={16 / 9}>
      <span>media</span>
    </AspectRatio>
  ),
  avatar: (
    <Avatar>
      <AvatarFallback>JD</AvatarFallback>
    </Avatar>
  ),
  checkbox: <Checkbox checked />,
  collapsible: (
    <Collapsible>
      <CollapsibleTrigger>Toggle</CollapsibleTrigger>
      <CollapsibleContent>Body</CollapsibleContent>
    </Collapsible>
  ),
  progress: <Progress value={40} />,
  radioGroup: (
    <RadioGroup value="a">
      <RadioGroupItem value="a" />
    </RadioGroup>
  ),
  scrollArea: (
    <ScrollArea>
      <p>content</p>
    </ScrollArea>
  ),
  separator: <Separator />,
  skeleton: <Skeleton className="h-4 w-4" />,
  slider: <Slider value={[40]} />,
  switch: <Switch checked />,
  calendar: <Calendar mode="single" selected={new Date(2026, 11, 14)} />,
  carousel: (
    <Carousel>
      <CarouselContent>
        <CarouselItem>one</CarouselItem>
        <CarouselItem>two</CarouselItem>
      </CarouselContent>
    </Carousel>
  ),
  collapsibleOpen: (
    <Collapsible open>
      <CollapsibleTrigger>Toggle</CollapsibleTrigger>
      <CollapsibleContent>Body</CollapsibleContent>
    </Collapsible>
  ),
  label: <Label htmlFor="x">Name</Label>,
  sidebarProvider: (
    <SidebarProvider>
      <p>content</p>
    </SidebarProvider>
  ),
  tabs: (
    <Tabs value="a">
      <TabsList>
        <TabsTrigger value="a">A</TabsTrigger>
      </TabsList>
      <TabsContent value="a">Panel</TabsContent>
    </Tabs>
  ),
  toggle: <Toggle pressed>Bold</Toggle>,
  toggleGroup: (
    <ToggleGroup type="single" value="a">
      <ToggleGroupItem value="a">A</ToggleGroupItem>
      <ToggleGroupItem value="b">B</ToggleGroupItem>
    </ToggleGroup>
  ),
};

describe("SSR markup carries no style attributes", () => {
  for (const [name, element] of Object.entries(CASES)) {
    it(name, () => {
      const html = renderToString(element);
      expect(html, html).not.toContain(' style="');
    });
  }
});
