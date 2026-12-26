# Compound Component Pattern

## When to Use

Use compound components when multiple related elements need to share implicit state:
- Tabs (TabList, Tab, TabPanels, TabPanel)
- Select/Combobox (Trigger, List, Item, Group)
- Menu (Trigger, List, Item, Separator)
- Dialog (Trigger, Content, Title, Description, Close)
- Accordion (Item, Trigger, Content)
- Disclosure/Popover/Tooltip

## Pattern

```tsx
// Parent manages state, provides via Context
const TabsContext = createContext<TabsContextValue | null>(null);

function Tabs({ defaultIndex = 0, children, onChange }) {
  const [activeIndex, setActiveIndex] = useState(defaultIndex);

  const context = useMemo(() => ({
    activeIndex,
    setActiveIndex: (index: number) => {
      setActiveIndex(index);
      onChange?.(index);
    },
  }), [activeIndex, onChange]);

  return (
    <TabsContext.Provider value={context}>
      <div role="tablist">{children}</div>
    </TabsContext.Provider>
  );
}

// Subcomponents consume context
function TabList({ children }) {
  return <div role="tablist">{children}</div>;
}

function Tab({ index, children, disabled }) {
  const context = useContext(TabsContext);
  const isActive = context?.activeIndex === index;

  return (
    <button
      role="tab"
      aria-selected={isActive}
      aria-controls={`panel-${index}`}
      id={`tab-${index}`}
      tabIndex={isActive ? 0 : -1}
      disabled={disabled}
      onClick={() => !disabled && context?.setActiveIndex(index)}
    >
      {children}
    </button>
  );
}

function TabPanels({ children }) {
  return <div>{children}</div>;
}

function TabPanel({ index, children }) {
  const context = useContext(TabsContext);
  const isActive = context?.activeIndex === index;

  return (
    <div
      role="tabpanel"
      aria-labelledby={`tab-${index}`}
      id={`panel-${index}`}
      hidden={!isActive}
    >
      {isActive ? children : null}
    </div>
  );
}

// Attach subcomponents
Tabs.List = TabList;
Tabs.Tab = Tab;
Tabs.Panels = TabPanels;
Tabs.Panel = TabPanel;

// Usage - declarative, flexible composition
<Tabs defaultIndex={0} onChange={handleChange}>
  <Tabs.List>
    <Tabs.Tab index={0}>Account</Tabs.Tab>
    <Tabs.Tab index={1}>Profile</Tabs.Tab>
    <Tabs.Tab index={2}>Settings</Tabs.Tab>
  </Tabs.List>
  <Tabs.Panels>
    <Tabs.Panel index={0}>Account content</Tabs.Panel>
    <Tabs.Panel index={1}>Profile content</Tabs.Panel>
    <Tabs.Panel index={2}>Settings content</Tabs.Panel>
  </Tabs.Panels>
</Tabs>
```

## Required For (Gate 04)

These components MUST use compound pattern:
- Tabs, Select, Combobox, Menu, Dialog
- Accordion, Disclosure, Popover, Tooltip

## Anti-patterns (Blocked by Gate 04)

```tsx
// ❌ Prop soup - too many props
<Tabs
  tabs={[{ label: 'Tab 1', content: '...' }, ...]}
  activeIndex={0}
  onChange={...}
  showIcons={true}
  iconPosition="left"
  variant="underline"
  animated={true}
  animationDuration={200}
/>

// ❌ Boolean explosion
<Modal
  showTitle={true}
  titleText="Title"
  showDescription={true}
  descriptionText="Description"
  showCloseButton={true}
  closeButtonPosition="top-right"
  showFooter={true}
  footerContent={<button>OK</button>}
/>
```
