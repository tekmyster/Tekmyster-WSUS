# WebUI Global Design Directive

This directive applies to the entire WebUI.

## Law

The application must feel like a native Windows administrative tool, not a generic web application.

Every current and future WebUI component should be evaluated against this principle:

> If Microsoft built a modern browser-based replacement for MMC, Active Directory Users and Computers, Group Policy Management, WSUS, DNS Manager, and Computer Management into a single application, this interface should feel like that product.

Favor familiarity, efficiency, consistency, and information density over trendy web design patterns.

## Reference Applications

Use the following as design references:

- Active Directory Users and Computers (`dsa.msc`)
- Group Policy Management Console
- DNS Manager
- DHCP Manager
- Computer Management
- Event Viewer
- Services (`services.msc`)
- Windows Server Manager
- Failover Cluster Manager
- Hyper-V Manager
- Windows Explorer

The goal is not pixel-perfect copying. The goal is that an experienced Windows administrator immediately feels at home.

## Design Philosophy

This is a systems administration console.

It is not:

- a SaaS dashboard
- a marketing site
- Material Design
- mobile-first
- card-first
- an analytics dashboard

It must be:

- fast
- dense
- efficient
- information-rich
- keyboard friendly
- professional
- restrained

## Visual Style

Prefer:

- subtle borders
- flat panes
- clean separators
- compact spacing
- restrained colors
- Windows accent colors
- minimal gradients
- rectangular controls
- functional layouts

Avoid:

- oversized cards
- excessive shadows
- floating containers
- giant rounded corners
- colorful badges
- unnecessary animations
- decorative graphics
- oversized icons
- excessive whitespace

## Window Layout

Use classic administrative layouts:

- header
- toolbar
- navigation
- primary work area
- details pane
- status bar

Prefer functional panes:

- Navigation Tree | Content
- Content | Details
- List | Properties
- Results | Log
- Tree | Grid

Avoid stacking unrelated cards vertically.

## Navigation

Navigation should resemble MMC.

Use:

- tree views
- hierarchical navigation
- folders
- expand/collapse
- context menus
- breadcrumbs where appropriate

Avoid:

- large navigation cards
- animated page transitions
- mobile accordion layouts as the desktop primary model

## Toolbars

Each page should have a Windows-style toolbar.

Common actions:

- Refresh
- New
- Delete
- Deploy
- Search
- Filter
- Properties
- Connect
- Disconnect
- Export

Primary actions belong first. Dangerous actions should be separated.

## Buttons

Buttons should resemble Windows desktop controls:

- compact
- rectangular
- consistent height
- consistent padding

Avoid oversized rounded pills and giant desktop touch targets.

## Tables

Administrative pages should prefer tables over cards.

Tables should support, where applicable:

- sorting
- filtering
- column resizing
- column hiding
- column reordering
- multi-select
- context menus
- double click
- keyboard navigation
- sticky headers

## Trees

All tree views should resemble Windows Explorer/MMC.

Requirements:

- connector lines
- correct indentation
- Windows-style expand/collapse
- small icons
- compact rows
- checkbox support where selection applies
- lazy loading where needed

## Details Panes

Selecting an object should populate a details pane whenever possible.

Avoid navigating away unnecessarily.

Details panes should show:

- properties
- status
- relationships
- deployment eligibility
- logs
- history
- metadata

## Property Pages

Use tabbed property dialogs similar to Windows:

- General
- Security
- Deployment
- Advanced
- History
- Permissions
- Logs

Do not place every option on one long scrolling page.

## Dialogs

Dialogs should resemble Windows configuration dialogs:

- title
- description
- content
- buttons aligned consistently
- OK
- Cancel
- Apply
- Close

Avoid oversized modals.

## Status Indicators

Status should rely on compact icons, small indicators, and text.

Avoid oversized colored badges.

Status indicators should be integrated into rows and detail panes.

## Icons

Use a consistent Windows administrative icon style.

Examples:

- computer
- server
- domain
- OU
- folder
- certificate
- script
- service
- policy
- database
- event log
- update
- warning
- error
- success

Icons should generally be 16x16 or 20x20.

Avoid:

- modern colorful icon libraries
- emoji-style graphics
- oversized icons
- Material icon styling

## Typography

Typography should resemble Windows administrative applications.

Hierarchy should come from:

- size
- weight
- spacing

Avoid giant headings and color-heavy hierarchy.

## Spacing

Reduce whitespace throughout the application.

Information density matters.

Target 30-50% more visible information per screen than earlier card-like implementations.

## Context Menus

Where appropriate, support right-click context menus.

Examples:

- Deploy
- Properties
- Rename
- Refresh
- Ping
- Remote Desktop
- Copy
- Export
- Group Policy

Prefer context menus over placing every possible action on screen.

## Keyboard Support

Support keyboard-first administration:

- arrow navigation
- Enter
- Space
- Delete
- F2 Rename
- F5 Refresh
- Ctrl+A
- Shift selection
- Ctrl selection
- Escape

## Multi-Selection

Every applicable object list should support:

- single selection
- multi-selection
- range selection
- Ctrl-click
- Shift-click
- Select All

Selection must remain consistent across the application.

## Progress

Long-running operations should display:

- progress
- status
- live output where supported
- errors
- completion state

Avoid spinning loaders with no useful information.

## Logging

Every administrative action should produce viewable logs.

Examples:

- deployment
- discovery
- synchronization
- directory queries
- scripts
- updates
- connections

Logs should be searchable.

## Consistency

Every page must feel like part of the same application.

Controls should appear in the same locations.

Toolbars, dialogs, trees, tables, details panes, and selection behavior must remain consistent.

## Responsive Design

Desktop is primary.

Tablet is secondary.

Mobile must remain usable, but mobile aesthetics must not dictate the desktop layout.

Do not sacrifice desktop productivity to optimize for mobile.

## Implementation Rule

Before implementing or revising any WebUI component, check it against this directive.

If a design choice conflicts with this directive, the directive wins unless the user explicitly overrides it.
