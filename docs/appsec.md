# Checking your own app: `pah appsec`

`pah scan` asks whether code someone else wrote is safe to open. `pah appsec` asks the other question: can someone
break into the app your agent built for you? It reads the code for the sixteen holes attackers try first in web apps
made quickly with AI, the ones on every "how I hacked a vibe-coded app" list:

| # | The attack | Rule | What the check looks for |
| --- | --- | --- | --- |
| 1 | Script in your username | PAH-W001 | `dangerouslySetInnerHTML`, `innerHTML`, `v-html`, `{@html}`, `\| safe`, `<%-`, `{{{ }}}`, `Markup`/`mark_safe`/`render_template_string` built from data, request data pasted into an HTML response; nothing a sanitizer has cleaned |
| 2 | Change the ID in the URL | PAH-W002 | A route that looks a record up (`findUnique`, `findById`, `query.get`, `objects.get`) by an ID from the request with no owner in the query and no owner check after it; Django REST Framework viewsets and class-based detail, update and delete views that serve `objects.all()` without `get_queryset`. Whether a table has an owner is told by its columns as well as by its name |
| 3 | Type /admin | PAH-W003 | Admin routes, routers mounted at `/admin`, Next.js admin pages that load data on the server and Flask or FastAPI admin blueprints with no role check on the server (a sign-in alone is not one); routes that send every user account to anyone who can call them. A role check counts wherever it lives: a Next.js `middleware`, the mounted router's own routes, or a helper in another file (`canViewUsers(auth)` that returns `user.isAdmin`) |
| 4 | API key in the browser | PAH-W004 | Secret names behind a public prefix (`NEXT_PUBLIC_OPENAI_API_KEY`, `VITE_SUPABASE_SERVICE_ROLE_KEY`), `dangerouslyAllowBrowser: true`, AI and payment APIs called from browser code, and real keys (OpenAI, Anthropic, Stripe live, Supabase service role, ...) written into browser code |
| 5 | Prompt-inject your AI | PAH-W005 | The model's answer passed to `eval`, `exec`, a shell, raw SQL or `innerHTML`; request text written into the system prompt; an agent given a tool that runs SQL, code or shell commands (`SQLDatabaseToolkit`, a Python REPL, a shell tool) |
| 6 | Admin at signup | PAH-W006 | The whole request body saved into a record (`User.create(req.body)`, `data: body`, `User(**request.json)`, `setattr` over the request), `role`, `isAdmin`, `plan` or `credits` set from the request, roles read from Supabase `user_metadata`, `fields = "__all__"`, a NestJS body typed by an interface or by a class no `ValidationPipe({ whitelist: true })` cleans, roles set through an admin SDK (`setCustomUserClaims`, `updateUserById`) from what the request says |
| 7 | Edit the price | PAH-W007 | `unit_amount`, `price`, `total` or `amount` taken from the request in payment code. Looking a price up by an ID from the request is fine |
| 8 | Fake a payment | PAH-W008 | Webhook routes that never verify the provider's signature, whatever their address is (a route that acts on `invoice.paid` or `checkout.session.completed` is one), success pages that mark an order paid without asking the provider, browser code that writes `is_pro`, `paid` or `payment_status` itself (a bare `status` counts only on a payments, orders or subscriptions table), and any route that takes an event about money, grants something for it and proves nothing about its sender, whatever the provider is called |
| 9 | Redeem it 100 times | PAH-W009 | Coupon, gift card, credit and stock code that reads, checks "used" and then updates in separate steps, with no conditional update, lock or unique constraint; the same shape without those words: a field that is read, compared and written back lower |
| 10 | Order -1 items | PAH-W010 | A quantity from the request with no lower bound, especially when it is multiplied into a total; zod `quantity: z.number()` and pydantic `quantity: int` without one; a number from the request taken off a balance, stock or points that nothing keeps above zero |
| 11 | Guess the login code | PAH-W011 | Routes that compare a login or reset code, or a password, with no attempt limit anywhere (route, file or a global rate limiter; a password is medium), a value from the request compared with a kept code or PIN before the route lets somebody in, and codes made with `Math.random()` or Python's `random` |
| 12 | Query your database | PAH-W012 | SQL built from template literals, f-strings, `%` or `+`, or through the raw pieces of a query builder (`sql.raw`, `RawSQL`, `.extra()`, `text()`, `orderBy` with a name from the request), in one go or step by step (`query += ...`, a list of conditions that is joined); values that reach a MongoDB filter in the shape the client sent; Firestore, Storage and Supabase rules that ask for nothing but a sign-in (`sql\`\`` tagged templates and parameters are fine); Supabase tables with no row level security, policies with `using (true)` and policies that open the rows with no owner (`user_id is null or ...`), judged on the database the migrations leave behind: they are replayed in order, comments ignored, so a policy a later migration drops is not reported; Firebase rules in test mode or `if true`; MongoDB `$where` built from data, and request values put into a MongoDB query as sent (`{"$ne": null}` matches any record) |
| 13 | .env in Git | PAH-W013 | `.env` files git tracks, `.env` files in git history after they were deleted, `.env` files with secrets that `.gitignore` does not cover, real keys in `.env.example` (a provider's key format, or a third-party key that looks real; generated sample secrets and test keys are what such files are for), real keys in code |
| 14 | Upload a non-photo | PAH-W014 | Uploads saved under the name the uploader sent (`file.originalname`, `file.name`, `f.filename` without `secure_filename`, express-fileupload's `file.mv()`), stored with no type or size check, or with SVG allowed |
| 15 | Reach the server itself | PAH-W015 | Request data in a shell command (`exec("ping " + host)`, `shell=True`), run as code, naming a file (`../`), or as the address the server fetches; a list of arguments, a checked base folder, a compared host name and numbers are fine. The value is followed into the app's own functions, in other files too, and a check counts only when it looks at that value |
| 16 | Write your own login token | PAH-W016 | A JSON web token that is decoded and believed without its signature being checked (`jwt.decode(token)` in JavaScript, `verify_signature: False` in PyJWT, the middle part unpacked by hand, `algorithms: ["none"]`). Reading it for the issuer and then checking it, and a token that just came from the provider, are fine |

It also reads the workflows in `.github/workflows` the way a stranger would: a pull request whose code runs with the repository's secrets
(PAH-I008, `pull_request_target` with a checkout of its head, or a `workflow_run` that starts a file the pull request's own run uploaded), an
issue title or a comment pasted into a script (PAH-I009), an AI agent that anyone's issue can start (PAH-I011), and secrets that are sent or
written out (PAH-I010). When the workflow checks who is asking, the finding is a question instead of an error. `pah scan` lists the same things
as low, because they put the project at risk and not the person who downloads it.

```
pah appsec                    # this folder
pah appsec path/to/app --json # every finding, for an agent or a script
pah appsec . --sarif-out appsec.sarif --github   # in GitHub Actions: annotations and code scanning
```

High findings make the verdict FIX (exit 2), medium ones REVIEW (exit 1). Each finding names the file, the line and
the fix. Secret values are never printed: a key shows as its kind and first four characters.

## Ask the running app: `--confirm`

Reading code says where a hole should be. When your app is running on your own computer, the check can also ask it:

```
pah appsec path/to/app --confirm http://localhost:3000
pah appsec path/to/app --confirm http://localhost:3000 --header "Cookie: session=..."   # as an ordinary test user
```

For each finding it says one of three things: confirmed, not shown or not tried. The answers are mechanical, no model judges anything:

| Finding | What it sends | Confirmed when |
| --- | --- | --- |
| Script (PAH-W001) | a harmless tag with a random mark | the tag comes back as a tag, in an HTML page |
| Admin page (PAH-W003) | the plain address | it answers, is no sign-in page, and is not what every made-up address shows |
| Query (PAH-W012) | `1`, `1'` and `1''`; then conditions that hold and that do not, only with `AND` | one quote breaks the query and two mend it, or the conditions change the answer, twice the same way |
| Address the server calls (PAH-W015) | the address of a listener that the check opens on this computer | the listener is called |
| File named by the request (PAH-W015) | `../package.json` and the like | the file of your app comes back |
| Files that should not be served | `/.env`, `/.env.local`, `/.env.production`, `/.git/HEAD` | they are served; only the number of settings is printed |

- **Only your own computer.** The address has to be localhost or a loopback address, every address that its name stands for is checked, and redirects are not followed.
- **Only GET, and only where the code behind the address changes nothing** as far as the check can see. The rest is listed as *not tried*, with the reason: it is a POST, it would create an
  account, it takes two users, no address leads there. At most 300 requests, one after the other, in 90 seconds.
- **It does not start your app.** You do, best with made-up data. The rule of this project stays: `pah` never runs what it checks. So use it for the app you are writing, not for a stranger's.
- ***Not shown* is not *safe*.** One attempt did not show the hole. Fix those findings too. Most findings cannot be tried this way at all: of 340 in the smaller apps of the evaluation, 188 are of a
  kind it does not try, and of the other 152 it could try 32. For 39 it found no address, 29 happen in the browser, 22 need a value that the code does not name, 19 take a POST and 11 would write.

In JSON the answers stand under `confirmation`. The MCP server does not offer this option, so an agent cannot switch it on by itself there.

## While your agent writes the code

With the Claude Code hooks installed (`pah install`, or the plugin), every file the agent writes or edits is checked
for the holes that one file can show on its own: HTML from data, keys in browser code, model output run as code, a
whole request saved into a record, prices from the request, unsigned webhooks, guessable codes, SQL built from
strings, keys in code and upload names. The agent gets the finding and the fix right after the write, as context, and
fixes it before moving on. It never blocks the write. Ownership, admin routes, races, rate limits and row level
security depend on other files, so only `pah appsec` reports those. `PAH_NO_APP_HINTS=1` turns the notes off.

## What it is and is not

- **It reads, never runs.** Like `pah scan`, nothing in the folder is executed. In a git repository it asks git which
  files are tracked and which `.env` files history holds, with hooks and fsmonitor switched off.
- **It is a set of heuristics that starts at each route and follows what a visitor sent.** It knows Express, Hono, Fastify
  (with its hooks), NestJS, tRPC, Nuxt, Next.js (route handlers, pages, server actions, middleware), Remix and React Router (loaders and
  actions), SvelteKit, Firebase callable functions, Flask, FastAPI, Django (functions and class-based views) and Django REST Framework, Prisma, Drizzle, Mongoose, Sequelize, SQLAlchemy, Supabase, Firebase and Stripe well, and other stacks less. Across files it
  follows:
  - the function a route hands request data to, and the ones that function calls (services, repositories, class methods, default and
    renamed imports): a price, a whole body, a prompt, a coupon, a login or a code is judged where the work is done;
  - guards that stand somewhere else: where a router is mounted (`app.use('/admin', requireAdmin, router)`,
    `include_router(..., dependencies=[...])`), on the route that calls a controller in another file, and in role-check helpers;
  - what stands around a value: a template that prints cleaned HTML, a computed property, a function that builds a prompt, a query kept
    under a name;
  - the schema a form goes through: one that lets `role`, `is_admin` or `plan` in counts as a visitor setting it;
  - imports (to tell which browser files run) and the order of Supabase migrations.

  Each part of a path or a command that came from the request needs a check of its own, a comparison in a log line or in an answer is no
  check, and one webhook's signature check does not vouch for the webhook beside it. It can still miss a hole that is spread wider than
  this, and it can flag code whose protection lives somewhere it did not look; each finding says what it saw. In server actions, tRPC
  procedures, Convex functions and Supabase filters the arguments count as what a stranger sent.
- **Comments check nothing.** A check that is commented out, planned in a TODO or described in a docstring is not a check, and a role that is
  shown or set (`<td>{u.role}</td>`, `data: { role: "admin" }`) is not one that is asked for.
- **It says what it did not read.** Server code in PHP, Go, Ruby, Java and other languages it does not know, or present only as built files, makes the
  result INCOMPLETE and never PASS.
- **A PASS is not a security review.** Hosting settings (is row level security on in the dashboard? is the webhook
  secret set?), dependencies (`pah audit --online`), business rules and anything decided at run time are outside it.
  [skills/app-security](../skills/app-security/SKILL.md) walks an agent through the rest, attack by attack.
- **Code that never runs is not judged like code that does.** Test, fixture, example and seed files are reported as
  low at most, and so are browser files nothing in the app imports (it follows the imports from the entry points:
  server code, framework routes and pages, `main`/`App`). Dependencies, build output (`node_modules`, `dist`, `.next`,
  minified and hashed bundles), files a generator wrote (`@generated`, `DO NOT EDIT`; "auto-generated by an AI assistant" is not one) and third-party libraries copied into a static folder (a version and
  license banner) are skipped. A key is reported at full severity wherever it sits: it is exposed in the repository
  whether or not its file runs.
- **How well it works, measured on apps it had never seen** ([the held-out evaluation](appsec-eval.md), three rounds, 92 apps). In the latest round, on 15 apps built with AI, 18 of the 60
  findings that could be decided were real holes (30%, 95% interval 20–43%), spread over 9 of the 15 apps. On 10 large, careful projects none of 60 findings looked at was real. On apps built to be attacked it finds about
  two thirds of the documented vulnerabilities (32 of 50, round two). So it is worth running on an app that an agent wrote quickly, and every finding is a lead to confirm by reading the code, which is how
  the agent-facing skill uses it. The false causes found in each round have been corrected since, but how much that helps on yet another app only the next round can say: last time it was much less
  than on the apps the corrections were made with. Of small apps that a red team wrote without knowing the rules, the last four rounds before each fix caught 11 of 20, 8 of 20, 7 of 20 and 9 of 15 holes and left 17 of 20,
  16 of 20, 15 of 20 and 12 of 15 safe apps alone.
- **A large project takes minutes.** Most apps take a few seconds; one with 10,000 files took four minutes. `--max-seconds` sets a limit, and what was not read is said.
- **It does not change the scan.** These rules live in their own command; `pah scan`, its benchmarks and the
  held-out evaluation are untouched.
