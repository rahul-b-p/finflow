# FinFlow UI handoff

Open FinFlow.html in a browser. All screens, sample records, and interactions are contained in this file. Start on Financial overview. Use the Preview selector in the header to move between the member, administration and sign-in workspaces or inspect an exceptional state directly. The mobile menu contains the workspace navigation. Reload the file to restore the fixtures.

## Reviewing the requirements

Screen-map.csv maps screen titles and routes to the SRS functional IDs or numbered modules in application-modules.md. The BRD defines a responsive English-language web product. The module reference supplies the payment methods, approval lifecycle, four seeded services, channel preferences and operational screens. The technical overview supplies the session recovery flow and audit revision comparison.

| Review path | What to inspect |
| --- | --- |
| Member → Payment schedule → View → Make payment | Method selection, authorization, pending result, success receipt, failure and retry |
| Member → Services → Loan EMI Manager → Subscribe | Create a subscription with a payment name, INR amount and due date, then open its workflow, reschedule or attach evidence |
| Member → Feature access → Request access | Submit a reason, switch to Admin → Access control, approve the request, then return to Payments to download a statement |
| Sign-in → Create account | Submit a fictional account, inspect its pending state, approve it in People, then continue through the authenticator screen. The demo verification code is 123456 |
| Admin → Service catalog → Create service | Create a service, choose a lifecycle, edit availability and inspect the member catalog |
| Admin → Workflows → Open editor | Add, reorder or remove a task, set timing and delivery channel, then publish the next version |
| Admin → Payment operations | Verify or reject evidence, request a refund, inspect a gateway event and preview duplicate handling |
| Admin → Communications | Edit a channel template, preview substitutions and inspect masked delivery attempts |
| Admin → Audit trail | Filter events by module, entity, actor, operation, date range or masked IP. Inspect a revision for before and after values |
| Sign-in → Refreshing your session | Observe automatic recovery or select the three-failure branch to review forced sign-in |

## Bringing the designs into Figma

1. Unzip the design kit. Under SVG, choose Desktop (1440 px) or Mobile (390 px), then the workspace.
2. Open a Figma Design file and drag individual .svg files from that folder onto the canvas. Use the screen map to locate a particular route.
3. Each export uses vector shapes and text, with related layers grouped. Font substitution can change text metrics. The design uses Georgia for headings and Arial for controls and body copy.
4. Use the HTML prototype to reference interactions. SVG captures each screen at a fixed viewport width. Add Figma frames, components, Auto Layout constraints and prototype connections as needed.

## Implementation boundaries

The preview uses synthetic INR data and local, in-memory state. The preview selector deliberately exposes every screen for design review. App navigation demonstrates privilege gating. Sign-in, role changes, transaction outcomes, refunds, dispatches, service scheduling, and audit entries illustrate UI behavior. Production enforcement belongs to the Spring Boot APIs. The QR and gateway handoffs are illustrative. The statement PDF action opens the browser print dialog.

Foundation, encryption at rest, session-scoped ID obfuscation, migration rollback, queue behavior and webhook verification are implementation requirements. API latency, availability and concurrency require independent system tests. The source documents provide no OpenAPI endpoint file or completed brand identity. The designs use illustrative field names, a forest-green palette and an editorial serif heading style. Replace fixture values and bind the components to the approved API contract during implementation.
