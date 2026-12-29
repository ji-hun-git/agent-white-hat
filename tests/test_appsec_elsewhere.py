"""What the rest of an app says about a line that looks like a hole (pah/elsewhere.py, pah/whose.py). Every pair is a mistake that the second
held-out round of docs/appsec-eval.md showed: the safe code that was reported, and beside it the hole that must still be. All inputs are
written for the test."""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("PAH_HOME", (_pah_home := tempfile.TemporaryDirectory(prefix="pah-test-home-", ignore_cleanup_errors=True)).name)  # never the records in the home folder of whoever runs this
sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_appsec import Case  # noqa: E402

MEMBER = """
    export default async function handler(req, res) {
      const session = await getServerSession(req, res, authOptions);
      if (!session) return res.status(401).end();
      const { teamId, id: invoiceId } = req.query;
      const userId = session.user.id;
      const team = await prisma.team.findUnique({
        where: {
          id: teamId,
          users: { some: { userId } },
        },
      });
      %s
      const invoice = await prisma.invoice.findUnique({ where: { id: invoiceId%s } });
      return res.json(invoice);
    }
"""
CHAIN = """
    export function register(app) {
      app.delete("/v1/monitors/:id", async (c) => {
        const workspaceId = c.get("workspace").id;
        const { id } = c.req.param();
        const row = await db
          .select()
          .from(invoices)
          .where(and(eq(invoices.id, Number(id)), eq(invoices.%s, %s)))
          .get();
        if (!row) throw new HTTPException(404);
        await db.update(invoices).set({ active: false }).where(eq(invoices.id, Number(id))).run();
        return c.json({});
      });
    }
"""


class WhoseTest(Case):
    def test_a_team_of_ones_own_and_its_invoice(self):
        self.clean("PAH-W002", {"pages/api/teams/[teamId]/invoices/[id].ts": MEMBER % ("if (!team) return res.status(401).end();", ", teamId")})

    def test_a_team_that_was_looked_up_and_not_asked_about(self):
        self.hit("PAH-W002", {"pages/api/teams/[teamId]/invoices/[id].ts": MEMBER % ("", ", teamId")})

    def test_a_team_of_ones_own_and_an_invoice_of_anybody(self):
        self.hit("PAH-W002", {"pages/api/teams/[teamId]/invoices/[id].ts": MEMBER % ("if (!team) return res.status(401).end();", "")})

    def test_a_chain_of_calls_that_asks_for_the_workspace(self):
        self.clean("PAH-W002", {"src/routes/monitors.ts": CHAIN % ("workspaceId", "workspaceId")})

    def test_a_chain_of_calls_that_asks_for_nothing(self):
        self.hit("PAH-W002", {"src/routes/monitors.ts": CHAIN % ("kind", '"http"')})

    ACTION = """
        "use server";
        import { closeAccount } from "@/lib/accounts";
        export const closeAccountAction = authActionClient
          .schema(z.object({ userId: z.string(), reason: z.string() }))
          .action(async ({ ctx, parsedInput }) => {
            await closeAccount({ userId: %s });
          });
    """
    CLOSE = """
        export async function closeAccount({ userId }: { userId: string }) {
          await prisma.invoice.deleteMany({ where: { userId } });
          await prisma.account.delete({ where: { id: userId } });
        }
    """

    def test_an_action_on_ones_own_account(self):
        self.clean("PAH-W002", {"app/actions.ts": self.ACTION % "ctx.user.id", "lib/accounts.ts": self.CLOSE})

    DELETE = """
        import { deleteInvoice } from "@/lib/invoices";
        export async function DELETE(req: Request, { params }) {
          const session = await auth();
          const { id } = await req.json();
          await deleteInvoice({ id, userId: session.user.id });
          return Response.json({ ok: true });
        }
    """

    def test_a_function_that_asks_with_the_user_after_the_first_look(self):
        self.clean("PAH-W002", {"app/api/invoices/route.ts": self.DELETE, "lib/invoices.ts": """
            export async function deleteInvoice({ id, userId }) {
              const invoice = await prisma.invoice.findFirst({ where: { id } });
              if (!invoice) throw new Error("not found");
              const project = await getProjectFor({ projectId: invoice.projectId, userId });
              if (!project) throw new Error("not found");
              await prisma.invoice.delete({ where: { id } });
            }
        """})

    def test_a_function_that_only_writes_down_who_it_was(self):
        self.hit("PAH-W002", {"app/api/invoices/route.ts": self.DELETE, "lib/invoices.ts": """
            export async function deleteInvoice({ id, userId }) {
              const invoice = await prisma.invoice.findFirst({ where: { id } });
              if (!invoice) throw new Error("not found");
              await logEvent({ kind: "invoice.deleted", invoiceId: id, userId });
              await prisma.invoice.delete({ where: { id } });
            }
        """})

    def test_a_job_that_only_ones_own_machines_start(self):
        job = """
            export async function POST(req: Request) {
              const rawBody = await req.text();
              %s
              const { invoiceId } = JSON.parse(rawBody);
              const invoice = await prisma.invoice.delete({ where: { id: invoiceId } });
              return Response.json(invoice);
            }
        """
        self.clean("PAH-W002", {"app/api/cron/invoices/route.ts": job % "await verifyQstashSignature({ req, rawBody });"})
        self.clean("PAH-W002", {"app/api/cron/invoices/route.ts": job % 'if (req.headers.get("authorization") !== `Bearer ${process.env.CRON_SECRET}`) return new Response("no", { status: 401 });'})
        self.hit("PAH-W002", {"app/api/cron/invoices/route.ts": job % 'console.log("started");'})


class WebhookTest(Case):
    ROUTE = """
        const handler = async (req: Request) => {
          const body = await req.text();
          %s
          if (event.type === "checkout.session.completed") await prisma.user.update({ where: { id: event.userId }, data: { plan: "pro" } });
          return Response.json({ received: true });
        };
        export const POST = withLogging(handler);
    """

    def test_a_wrapped_handler_that_checks_the_signature(self):
        self.clean("PAH-W008", {"app/api/stripe/webhook/route.ts": self.ROUTE % 'const event = stripe.webhooks.constructEvent(body, req.headers.get("stripe-signature")!, process.env.STRIPE_WEBHOOK_SECRET!);'})

    def test_a_wrapped_handler_that_checks_nothing(self):
        self.hit("PAH-W008", {"app/api/stripe/webhook/route.ts": self.ROUTE % "const event = JSON.parse(body);"})

    def test_settings_of_ones_own_webhooks(self):
        self.clean("PAH-W008", {"app/api/webhooks/[webhookId]/route.ts": """
            export const GET = withWorkspace(async ({ workspace, params }) => {
              const webhook = await prisma.webhook.findUniqueOrThrow({ where: { id: params.webhookId, projectId: workspace.id } });
              return NextResponse.json(webhook);
            });
        """})

    def test_the_plan_is_asked_for_and_not_set(self):
        page = """
            export async function GET(req: Request) {
              const slug = new URL(req.url).searchParams.get("slug");
              %s
              return Response.redirect("/welcome");
            }
        """
        self.clean("PAH-W008", {"app/api/checkout/success/route.ts": page % "const shop = await prisma.project.findUnique({ where: { slug }, select: { plan: true, name: true } });"})
        self.hit("PAH-W008", {"app/api/checkout/success/route.ts": page % 'await prisma.project.update({ where: { slug }, data: { plan: "pro" } });'}, "high")

    def test_a_helper_beside_the_route_that_has_checked(self):
        paid = """
            export async function invoicePaid(req: Request, event) {
              await prisma.user.update({ where: { stripeId: event.data.object.customer }, data: { plan: "pro" } });
              return new Response("ok");
            }
        """
        route = """
            import { invoicePaid } from "./invoice-paid";
            export async function POST(req: Request) {
              const event = %s;
              return invoicePaid(req, event);
            }
        """
        self.clean("PAH-W008", {"app/api/stripe/webhook/route.ts": route % 'stripe.webhooks.constructEvent(await req.text(), req.headers.get("stripe-signature"), secret)', "app/api/stripe/webhook/invoice-paid.ts": paid})
        self.hit("PAH-W008", {"app/api/stripe/webhook/route.ts": route % "await req.json()", "app/api/stripe/webhook/invoice-paid.ts": paid})


class OwnWordsTest(Case):
    def test_an_sql_query_put_together_from_ones_own_words(self):
        query = """
            export async function list(db, ids: string[], after: string | null, name: string) {
              const cursor = after
                ? `AND (created_at < ?
                   OR (created_at = ? AND id > ?))`
                : "";
              const marks = ids.map(() => "?").join(",");
              return db.query(`SELECT * FROM invoices WHERE id IN (${marks}) ${%s} ORDER BY id`, [...ids]);
            }
        """
        self.clean("PAH-W012", {"src/store.ts": query % "cursor"})
        self.hit("PAH-W012", {"src/store.ts": query % "name"}, "high")

    def test_a_default_is_not_all_that_a_name_can_hold(self):
        route = """
            const LIST = "SELECT id, name FROM items WHERE shop_id = $1";
            router.get("/items", async (req, res) => {
              const { sort = "name", dir = "asc" } = %s;
              const { rows } = await pool.query(`${LIST} ORDER BY ${sort} ${dir}`, [req.session.shopId]);
              res.json(rows);
            });
        """
        self.hit("PAH-W012", {"src/items.js": route % "req.query"}, "high")
        self.hit("PAH-W012", {"src/items.js": route.replace("sort = ", "by: sort = ") % "req.query"}, "high")
        self.hit("PAH-W012", {"shop/items.py": "def rows(cur, shop, sort='name'):\n    cur.execute(f\"SELECT id FROM items WHERE shop = %s ORDER BY {sort}\", (shop,))\n"})

    def test_a_helper_of_the_file_that_is_told_fixed_words(self):
        code = """
            export async function claim(db, wanted: string) {
              const take = (range: string) => db.query(`SELECT id FROM jobs WHERE ${range} AND owner = ?`, [1]);
              await take("kind = 'mail'");
              await take(%s);
            }
        """
        self.clean("PAH-W012", {"src/jobs.ts": code % '"kind = \'sync\'"'})
        self.hit("PAH-W012", {"src/jobs.ts": code % "wanted"}, "high")

    def test_django_says_what_its_table_is_called(self):
        code = """
            def estimate(self, cursor, table):
                cursor.execute("SELECT reltuples FROM pg_class WHERE relname = '%%s';" %% %s)
        """
        self.clean("PAH-W012", {"shop/managers.py": code % "self.model._meta.db_table"})
        self.hit("PAH-W012", {"shop/managers.py": code % "table"}, "high")

    def test_a_script_somebody_of_the_project_starts(self):
        seed = 'def fill(cur, name):\n    cur.execute("INSERT INTO users VALUES (\'%s\')" % name)\n'
        self.clean("PAH-W012", {"scripts/seed.py": seed})
        self.hit("PAH-W012", {"shop/users.py": seed}, "high")

    def test_html_put_together_with_everything_escaped(self):
        page = """
            const esc = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;");
            function show(rows, total) {
              document.getElementById("list").innerHTML = rows.map((r) => '<li>' + %s + ' ' + (total / 3).toFixed(1) + '</li>').join("");
            }
        """
        self.clean("PAH-W001", {"public/js/list.js": page % "esc(r.comment)"})
        self.hit("PAH-W001", {"public/js/list.js": page % "r.comment"})

    def test_a_hint_that_is_always_a_fixed_text(self):
        field = """
            export function Field({ helpText, ...props }) {
              return <p dangerouslySetInnerHTML={{ __html: helpText || "" }} />;
            }
        """
        page = """
            import { Field } from "@/components/field";
            export default function Page({ team }) {
              return <Field helpText=%s />;
            }
        """
        self.clean("PAH-W001", {"components/field.tsx": field, "app/page.tsx": page % '"PNG or <b>JPG</b>"'})
        self.hit("PAH-W001", {"components/field.tsx": field, "app/page.tsx": page % "{team.about}"})

    def test_a_mail_runs_no_script(self):
        text = "<html><body><p>{{ message|safe }}</p></body></html>"
        self.clean("PAH-W001", {"templates/emails/alert.html": text})
        self.hit("PAH-W001", {"templates/pages/alert.html": text})

    def test_the_text_part_of_a_mail_has_no_tags(self):
        self.clean("PAH-W001", {"templates/alerts/down-text.html": "{{ name|safe }} is down since {{ since }}.\n"})
        self.hit("PAH-W001", {"templates/alerts/down-text.html": "{{ name|safe }} is down since {{ since }}.\n", "templates/alerts/page.html": '<div>{% include "alerts/down-text.html" %}</div>'})


class OtherPlacesTest(Case):
    def test_a_layout_asks_for_the_role(self):
        page = """
            export async function loader({ request }) {
              return { users: await prisma.user.findMany() };
            }
        """
        layout = 'import { adminMiddleware } from "~/middleware/admin";\nexport const middleware = [%s];\nexport default function Layout() { return null; }\n'
        name = "app/routes/admin+/users.tsx"
        self.clean("PAH-W003", {name: page, "app/routes/admin+/_layout.tsx": layout % "adminMiddleware"})

    def test_switches_and_demo_passwords_are_no_secrets(self):
        self.clean("PAH-W004", {".env.example": "NEXT_PUBLIC_PASSWORD_LOGIN_ENABLED=true\nNEXT_PUBLIC_DEMO_PASSWORD=demo\n"})
        self.hit("PAH-W004", {".env.example": "NEXT_PUBLIC_STRIPE_SECRET_KEY=\n", "app/page.tsx": "const key = process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY;"})

    def test_a_host_on_the_list_of_a_policy(self):
        self.clean("PAH-W004", {"src/policy.ts": '"use client";\nexport const csp = "connect-src \'self\' https://api.openai.com; script-src \'self\'";\n'})

    def test_an_area_code_is_no_secret(self):
        self.clean("PAH-W011", {"src/phones.ts": "const areaCode = Math.floor(200 + Math.random() * 700);\n"})
        self.hit("PAH-W011", {"src/phones.ts": "const resetCode = Math.floor(100000 + Math.random() * 900000);\n"})

    def test_a_long_code_nobody_can_guess(self):
        page = """
            export default async function Page({ params }) {
              const invite = await prisma.project.findUnique({ where: { %s: params.code } });
              return null;
            }
        """
        make = 'export const create = () => prisma.project.create({ data: { inviteCode: nanoid(24) } });\n'
        self.clean("PAH-W011", {"app/invites/[code]/page.tsx": page % "inviteCode", "lib/create.ts": make})

    def test_the_id_of_a_price_is_no_price(self):
        code = """
            export async function POST(req: Request) {
              const { period, price } = await req.json();
              const session = await stripe.checkout.sessions.create({ mode: "subscription", line_items: [{ quantity: 1, %s }] });
              return Response.json({ url: session.url });
            }
        """
        self.clean("PAH-W007", {"app/api/checkout/route.ts": code % 'price: period === "yearly" ? prices.yearly.id : prices.monthly.id'})
        self.hit("PAH-W007", {"app/api/checkout/route.ts": code % 'price_data: { currency: "usd", unit_amount: price }'}, "high")

    def test_a_role_rule_that_a_later_migration_wrote_anew(self):
        first = """
            create or replace function public.handle_new_user() returns trigger language plpgsql security definer as $$
            begin
              insert into public.profiles (id, role) values (new.id, new.raw_user_meta_data->>'role');
              return new;
            end; $$;
        """
        second = """
            create or replace function public.handle_new_user() returns trigger language plpgsql security definer as $$
            begin
              insert into public.profiles (id, role) values (new.id, 'member');
              return new;
            end; $$;
        """
        self.hit("PAH-W006", {"supabase/migrations/001_users.sql": first})
        self.clean("PAH-W006", {"supabase/migrations/001_users.sql": first, "supabase/migrations/002_users.sql": second})
        self.hit("PAH-W006", {"supabase/migrations/001_users.sql": second, "supabase/migrations/002_users.sql": first})


if __name__ == "__main__":
    unittest.main()
