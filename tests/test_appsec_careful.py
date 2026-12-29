"""Careful code that the app check took for a hole in the third held-out round, each beside the hole it looks like. All inputs are
written for the test."""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("PAH_HOME", (_pah_home := tempfile.TemporaryDirectory(prefix="pah-test-home-", ignore_cleanup_errors=True)).name)  # never the records in the home folder of whoever runs this
sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_appsec import Case, found  # noqa: E402

_LINES = ["Mk9vQ2xhd1pYc3R1dndLZGZnaGprbHF3ZXJ0eXVpb3A0NTY3ODkwUVdFUlRZVUlPUA", "QVNERkdISktMWlhDVkJOTXBvaXV5dHJld3FsMTJhc2RmZ2hqa2xtbmJ2Y3h6MDk4Nw"]


def pem(body: str, kind: str = "") -> str:
    return "-----BEGIN " + kind + "PRIVATE KEY-----" + body + "-----END " + kind + "PRIVATE KEY-----"


class PrivateKeyTest(Case):
    def test_a_key_in_every_way_it_is_written(self):
        for text in (f"const key = `{pem(chr(10) + chr(10).join(_LINES) + chr(10))}`;",
                     f'const key = "{pem(chr(92) + "n" + (chr(92) + "n").join(_LINES) + chr(92) + "n")}";',
                     'const key = "' + pem('\\n" +\n  "' + '\\n" +\n  "'.join(_LINES) + '\\n" +\n  "', "RSA ") + '";',
                     f"const key = `{pem(chr(10) + 'Proc-Type: 4,ENCRYPTED' + chr(10) + 'DEK-Info: AES-128-CBC,0011' + chr(10) * 2 + chr(10).join(_LINES) + chr(10), 'RSA ')}`;"):
            with self.subTest(text[:60]):
                self.hit("PAH-W013", {"src/lib/sign.ts": text})

    def test_the_line_without_a_key(self):
        cut_short = "MIIFRDCCAyygAwIBAgIUEPOR47ys6VDwMVB9tYoeEka83uQwDQYJKoZIhvcNAQELBQAwGTEXMBUGA1UEAwwObWktZG9taW5pby5jb20w"
        for text in ('const body = pem.replace("-----BEGIN PRIVATE KEY-----", "").replace("-----END PRIVATE KEY-----", "").replace(/\\s/g, "");',
                     f'const hint = "{pem(chr(92) + "n..." + chr(92) + "n")}";', f'const hint = "{pem(chr(92) + "n" + cut_short + chr(92) + "n")}";'):
            with self.subTest(text[:60]):
                self.clean("PAH-W013", {"src/lib/sign.ts": text})
                self.clean("PAH-W004", {"src/components/KeyField.tsx": text})


class PolicyTest(Case):
    OPEN = """
        create table public.orders (id uuid primary key, user_id uuid not null, total int);
        alter table public.orders enable row level security;
        create policy "%s" on public.orders for select to authenticated using (true);
    """

    def test_a_policy_that_is_altered_later(self):
        first = {"supabase/migrations/20260101000000_orders.sql": self.OPEN % "orders are read"}
        later = 'alter policy "orders are read" on public.orders using (%s);'
        self.hit("PAH-W012", first)
        self.clean("PAH-W012", {**first, "supabase/migrations/20260201000000_close.sql": later % "(select auth.uid()) = user_id"})
        self.hit("PAH-W012", {**first, "supabase/migrations/20260201000000_close.sql": later % "true"})
        self.hit("PAH-W012", {"supabase/migrations/20260101000000_orders.sql": (self.OPEN % "orders are read").replace("using (true)", "using (auth.uid() = user_id)"),
                              "supabase/migrations/20260201000000_open.sql": later % "true"})

    def test_the_roles_of_a_policy_that_is_altered(self):
        from pah.appsec import _altered
        policy = '"open to all" on public.orders for select to anon, "web user" using (true) with check (total > 0)'
        self.assertEqual(_altered(policy, ' on public.orders to service_role'), '"open to all" on public.orders for select to service_role using (true) with check (total > 0)')
        self.assertEqual(_altered(policy, ' on public.orders rename to "closed"'), policy)
        self.assertEqual(_altered(policy, ' on public.orders with check (user_id = auth.uid())'), policy.replace("(total > 0)", "(user_id = auth.uid())"))

    def test_what_the_name_of_a_policy_says(self):
        write = """
            create table public.notes (id uuid primary key, user_id uuid, body text);
            alter table public.notes enable row level security;
            create policy "%s" on public.notes for %s to authenticated using (true);
        """
        self.hit("PAH-W012", {"supabase/migrations/20260101000000_notes.sql": write % ("open for select", "delete")}, "high")

    def test_the_database_of_a_test_container(self):
        closed = (self.OPEN % "orders are read").replace("using (true)", "using (auth.uid() = user_id)")
        setup = "create table public.orders (id uuid primary key, user_id uuid not null, total int);"
        self.clean("PAH-W012", {"supabase/migrations/20260101000000_orders.sql": closed, "docker/init.sql": setup + "\ncreate table public.invoices (id uuid, user_id uuid);"})
        self.hit("PAH-W012", {"supabase/migrations/20260101000000_orders.sql": closed + "\ncreate table public.invoices (id uuid, user_id uuid);"})


class EndpointTest(Case):
    def test_a_file_beside_the_index_of_a_function(self):
        asked = """
            %s
              const { address } = await req.json();
              const page = await fetch(address);
              return new Response(await page.text());
            }%s
        """
        self.hit("PAH-W015", {"supabase/functions/admin-fetch/index.ts": asked % ("Deno.serve(async (req) => {", ");")})
        rule = 'export const refusal = (role: string) => (role === "admin" ? null : "admins only");\nexport async function target(req: Request) { return (await req.json()).userId; }\n'
        self.assertFalse(found({"supabase/functions/admin-fetch/rule.ts": rule}))

    def test_a_server_test(self):
        code = 'const key = "%s";' % ("sk" + "_live_" + "51HqLyjWDarjtT1zdp7dcQ8vN2xK4mR6tY9wB3cF")
        self.clean("PAH-W013", {"src/server/billing.servertest.ts": code})
        self.hit("PAH-W013", {"src/server/contest.ts": code})

    def test_the_settings_of_your_own_webhooks(self):
        route = """
            import { getServerSession } from "next-auth";
            export async function %s(req: Request) {
              const session = await getServerSession();
              if (!session) return new Response("no", { status: 401 });
              const event = await req.json();
              %s
              return Response.json({ ok: true });
            }
        """
        self.clean("PAH-W008", {"app/api/webhooks/route.ts": route % ("DELETE", "await db.webhook.delete({ where: { id: event.id, userId: session.user.id } });")})
        self.hit("PAH-W008", {"app/api/webhooks/stripe/route.ts": """
            export async function POST(req: Request) {
              const event = await req.json();
              if (event.type === "checkout.session.completed") await db.user.update({ where: { id: event.data.object.client_reference_id }, data: { plan: "pro" } });
              return Response.json({ ok: true });
            }
        """})


class HtmlTest(Case):
    CARD = """
        const escapeHtml = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/"/g, "&quot;");
        function badge(name, size = "20px") {
          const shown = %s;
          return `<b style="width:${size}">${shown}</b>`;
        }
        function card(person) {
          return `<div>${badge(person.name, "30px")}</div>`;
        }
        export function draw(el, person) { el.innerHTML = card(person); }
    """

    def test_functions_that_build_html(self):
        self.clean("PAH-W001", {"src/card.js": self.CARD % "escapeHtml(name)"})
        self.hit("PAH-W001", {"src/card.js": self.CARD % "name"})

    def test_a_parameter_named_like_a_fixed_text(self):
        fixed = 'function empty(el) { const html = "<p>nothing here</p>"; el.innerHTML = html; }\n'
        self.clean("PAH-W001", {"src/view.js": fixed})
        self.hit("PAH-W001", {"src/view.js": fixed + "function show(el, html) { el.innerHTML = html; }\nexport const load = async (el, id) => show(el, await (await fetch(`/notes/${id}`)).text());\n"})
        self.hit("PAH-W001", {"src/view.js": fixed + "export const load = (el, id) => fetch(`/notes/${id}`).then((r) => r.text()).then((html) => { el.innerHTML = html; });\n"})
        self.hit("PAH-W001", {"src/view.js": fixed + "function show(html) { box.innerHTML = html; }\nshow('<i>wait</i>');\nfetch('/notes/1').then((r) => r.text()).then(show);\n"})

    def test_a_picture_that_the_bundler_puts_in(self):
        page = 'import logo from "%s";\nexport const Logo = () => <span dangerouslySetInnerHTML={{ __html: logo }} />;\n'
        self.clean("PAH-W001", {"src/Logo.tsx": page % "./logo.svg?raw"})
        view = 'export function Note({ note }) { return <span dangerouslySetInnerHTML={{ __html: note.body }} />; }\n'
        self.hit("PAH-W001", {"src/Note.tsx": view})

    def test_a_state_that_is_only_given_cleaned_html(self):
        view = """
            import DOMPurify from "dompurify";
            import { useEffect, useState } from "react";
            export function Chart({ id }) {
              const [svg, setSvg] = useState("");
              useEffect(() => { fetch(`/charts/${id}`).then((r) => r.text()).then((t) => setSvg(%s)); }, [id]);
              if (!svg) {
                return null;
              }
              return <div dangerouslySetInnerHTML={{ __html: svg }} />;
            }
        """
        self.clean("PAH-W001", {"src/Chart.tsx": view % "DOMPurify.sanitize(t)"})
        self.hit("PAH-W001", {"src/Chart.tsx": view % "t"})


class InputTest(Case):
    def test_a_description_in_another_file(self):
        schema = """
            import { z } from "zod";
            const base = z.object({ id: z.string(), folder: z
              .string()
              .min(1)%s });
            export const apiClear = base.pick({ folder: true });
        """
        router = """
            import { exec } from "child_process";
            import { apiClear } from "@/db/schema";
            export const folders = createTRPCRouter({
              clear: protectedProcedure.input(apiClear).mutation(async ({ input }) => {
                exec(`rm -rf /srv/cache/${input.folder}`);
              }),
            });
        """
        self.clean("PAH-W015", {"src/db/schema.ts": schema % "\n              .regex(/^[a-z0-9-]+$/)", "src/server/routers/folders.ts": router})
        self.hit("PAH-W015", {"src/db/schema.ts": schema % "", "src/server/routers/folders.ts": router})

    def test_the_description_of_the_route_before_this_one(self):
        router = """
            import { z } from "zod";
            import { exec } from "child_process";
            export const folders = createTRPCRouter({
              show: protectedProcedure.input(z.object({ folder: z.string().uuid() })).query(({ input }) => db.folder.findFirst({ where: { id: input.folder } })),
              clear: protectedProcedure.input(%s).mutation(async ({ input }) => {
                exec(`rm -rf /srv/cache/${input.folder}`);
              }),
            });
        """
        self.hit("PAH-W015", {"src/server/routers/folders.ts": router % "z.object({ folder: z.string() })"})
        self.clean("PAH-W015", {"src/server/routers/folders.ts": router % "z.object({ folder: z.string().uuid() })"})
        renamed = (router % "z.object({ folder: z.string().uuid(), name: z.string() })").replace("exec(`rm", "const folder = %s;\n                exec(`rm").replace("cache/${input.folder}", "cache/${folder}")
        self.clean("PAH-W015", {"src/server/routers/folders.ts": renamed % "input.folder"})
        self.hit("PAH-W015", {"src/server/routers/folders.ts": renamed % "input.name"})

    def test_what_only_decides_which_way_to_go(self):
        lib = """
            import { exec } from "child_process";
            export async function restart(server%s) {
              const command = `docker restart ${%s}`;
              return exec(command);
            }
        """
        route = """
            import { restart } from "@/lib/restart";
            export async function POST(req: Request) {
              const { server } = await req.json();
              await restart(server);
              return Response.json({ ok: true });
            }
        """
        self.clean("PAH-W015", {"lib/restart.ts": lib % ("", 'server ? "remote" : "local"'), "app/api/restart/route.ts": route})
        self.hit("PAH-W015", {"lib/restart.ts": lib % ("", "server"), "app/api/restart/route.ts": route})
        self.clean("PAH-W015", {"lib/restart.ts": lib % (": number", "server"), "app/api/restart/route.ts": route})
        self.hit("PAH-W015", {"lib/restart.ts": lib % (": number | string", "server"), "app/api/restart/route.ts": route})


class PythonTest(Case):
    def test_the_name_of_a_table_that_stands_in_the_program(self):
        code = """
            TABLE_NAME = "events"
            def newest(cursor, order):
                cursor.execute("SELECT id FROM " + %s)
        """
        self.clean("PAH-W012", {"app/store.py": code % "TABLE_NAME"})
        self.hit("PAH-W012", {"app/store.py": code % "order"})

    def test_the_pages_of_the_admin(self):
        code = """
            from django import forms
            from django.contrib import admin
            from .models import UserProfile

            class ProfileForm(%s):
                class Meta:
                    model = UserProfile
                    fields = "__all__"
        """
        self.clean("PAH-W006", {"accounts/admin.py": code % "admin.ModelAdmin"})
        self.hit("PAH-W006", {"accounts/forms.py": code % "forms.ModelForm"})


class DrawingTest(Case):
    def test_a_place_on_a_page_is_no_balance(self):
        code = """
            export async function POST(req: Request) {
              const { amount, to } = await req.json();
              const session = await auth();
              const account = await db.account.findFirst({ where: { userId: session.user.id } });
              account.%s -= amount;
              await account.save();
              return Response.json(account);
            }
        """
        self.hit("PAH-W010", {"app/api/send/route.ts": code % "balance"})
        self.clean("PAH-W010", {"app/api/send/route.ts": code % "y"})


if __name__ == "__main__":
    unittest.main()
