import * as React from "react";
import { renderToString } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { Accordion, AccordionContent, AccordionItem, AccordionTrigger } from "@/shared/ui/accordion";
import { AspectRatio } from "@/shared/ui/aspect-ratio";
import { Avatar, AvatarFallback } from "@/shared/ui/avatar";
import { Checkbox } from "@/shared/ui/checkbox";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/shared/ui/collapsible";
import { Progress } from "@/shared/ui/progress";
import { RadioGroup, RadioGroupItem } from "@/shared/ui/radio-group";
import { ScrollArea } from "@/shared/ui/scroll-area";
import { Separator } from "@/shared/ui/separator";
import { Skeleton } from "@/shared/ui/skeleton";
import { Slider } from "@/shared/ui/slider";
import { Switch } from "@/shared/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/shared/ui/tabs";
import { Calendar } from "@/shared/ui/calendar";
import { Carousel, CarouselContent, CarouselItem } from "@/shared/ui/carousel";
import { Label } from "@/shared/ui/label";
import { SidebarProvider } from "@/shared/ui/sidebar";
import { Toggle } from "@/shared/ui/toggle";
import { ToggleGroup, ToggleGroupItem } from "@/shared/ui/toggle-group";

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
