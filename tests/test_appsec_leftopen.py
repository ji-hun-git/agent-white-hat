"""Doors that are left open without a dangerous call (pah/leftopen.py), and addresses whose host the program fixes itself (pah/reach.py):
holes of the second held-out round that no rule saw, each beside the code that has it right. All inputs are written for the test."""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("PAH_HOME", (_pah_home := tempfile.TemporaryDirectory(prefix="pah-test-home-", ignore_cleanup_errors=True)).name)  # never the records in the home folder of whoever runs this
sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_appsec import Case  # noqa: E402


class KeySignTest(Case):
    def test_every_kind_of_key_is_found_by_its_sign(self):
        """Only a file with the sign in it is searched for the key, so a pattern that gets a new beginning needs a new sign."""
        from pah.appsec import _secrets
        from pah.checkup import KEY_PATTERNS, KEY_SIGNS
        body = "aB3dE5gH7jK9mN1pQ3sT5vW7xY9zA2cD4fG6hJ8kL0nP2rS4tV6wX8yZ1bC3dF5g"
        made = {"Anthropic": ["sk-ant-" + "api03-" + body], "OpenAI": ["sk-" + "proj-" + body, "sk-" + "admin-" + body, "sk-" + body], "Meta / Llama": ["LLM|" + "8402957163048|" + body], "Google": ["AIza" + body[:35]],
                "GitHub": [f"gh{c}_" + body for c in "pousr"] + ["github_pat_" + body], "Hugging Face": ["hf_" + body], "npm": ["npm_" + body[:36]], "xAI": ["xai-" + body], "Groq": ["gsk_" + body],
                "OpenRouter": ["sk-or-v1-" + "3f9a1c7e5b2d8046" * 4], "Slack": [f"xox{c}-" + body for c in "abprs"], "Stripe": ["sk" + "_live_" + body, "rk" + "_live_" + body]}
        self.assertEqual({k for k, _ in KEY_PATTERNS}, set(KEY_SIGNS))
        for kind, keys in made.items():
            for key in keys:
                self.assertIn(f"{kind} key", [what for _, what, _ in _secrets(f'const key = "{key}";')], key[:12])
        for sign in ("AKIA", "ASIA"):
            self.assertEqual([what for _, what, _ in _secrets(f'id = "{sign}Q3EGR5TZ7WXY2BCD"\nsecret = "aB3dE5gH7jK9mN1pQ3sT5vW7xY9zA2cD4fG6hJ8k"\n')], ["AWS key"])


class KnownSecretTest(Case):
    SESSION = """
        const session = require("express-session");
        app.use(session({
          secret: %s,
          resave: false,
        }));
    """

    def test_the_secret_of_a_session(self):
        self.hit("PAH-W013", {"app.js": self.SESSION % '"keyboard cat"'}, "high")
        self.clean("PAH-W013", {"app.js": self.SESSION % "process.env.SESSION_SECRET"})

    TOKEN = """
        import jwt from "jsonwebtoken";
        const JWT_SECRET = %s;
        %s
        export const makeToken = (user) => jwt.sign({ id: user.id }, JWT_SECRET);
    """

    def test_the_secret_of_a_token(self):
        self.hit("PAH-W013", {"src/auth.ts": self.TOKEN % ('"mysecret123"', "")}, "high")
        self.clean("PAH-W013", {"src/auth.ts": self.TOKEN % ("process.env.JWT_SECRET", "")})

    def test_a_secret_for_when_the_setting_is_missing(self):
        spare = 'process.env.JWT_SECRET || "change-me-please"'
        self.hit("PAH-W013", {"src/auth.ts": self.TOKEN % (spare, "")})
        self.clean("PAH-W013", {"src/auth.ts": self.TOKEN % ('process.env.JWT_SECRET || ""', 'if (!JWT_SECRET) throw new Error("set JWT_SECRET");')})

    def test_a_secret_kept_in_the_settings_file(self):
        use = 'import jwt from "jsonwebtoken";\nimport { config } from "./config";\nexport const make = (u) => jwt.sign({ id: u.id }, config.jwtSecret);\n'
        self.hit("PAH-W013", {"src/auth.ts": use, "src/config.ts": 'export const config = {\n  jwtSecret: process.env.JWT_SECRET ?? "local-secret-1",\n};\n'})
        self.clean("PAH-W013", {"src/auth.ts": use, "src/config.ts": "export const config = {\n  jwtSecret: process.env.JWT_SECRET!,\n};\n"})

    def test_python(self):
        flask = "from flask import Flask\napp = Flask(__name__)\napp.secret_key = %s\n"
        self.hit("PAH-W013", {"app.py": flask % '"dev"'}, "high")
        self.clean("PAH-W013", {"app.py": flask % 'os.environ["SECRET_KEY"]'})
        self.hit("PAH-W013", {"app.py": flask % 'os.environ.get("SECRET_KEY", "dev")'})
        api = "from jose import jwt\nSECRET_KEY = %s\ndef make(data):\n    return jwt.encode(data, SECRET_KEY, algorithm='HS256')\n"
        self.hit("PAH-W013", {"auth.py": api % '"supersecretkey"'}, "high")
        self.clean("PAH-W013", {"auth.py": api % 'os.environ["SECRET_KEY"]'})

    def test_django_with_settings_of_its_own_for_production(self):
        base = 'SECRET_KEY = "a-key-for-the-laptop-only"\nINSTALLED_APPS = ["shop"]\n'
        self.hit("PAH-W013", {"config/base.py": base})
        self.clean("PAH-W013", {"config/base.py": base, "config/production.py": 'from .base import *\nSECRET_KEY = env("SECRET_KEY")\n'})

    def test_session_ids_from_the_clock(self):
        code = "app.use(session({ genid: (req) => %s, secret: process.env.SESSION_SECRET }));\n"
        self.hit("PAH-W011", {"app.js": code % "Date.now().toString()"}, "high")
        self.clean("PAH-W011", {"app.js": code % "crypto.randomUUID()"})

    def test_values_for_the_tests_are_no_secrets(self):
        self.clean("PAH-W013", {".env.test": "SESSION_SECRET=9f8a7c6b5d4e3f2a1b0c9d8e7f6a5b4c\n"})
        self.clean("PAH-W013", {".env.example": "SMTP_KEY_ADDRESS=noreply@mail-service.example.com\n"})


class SomebodyElsesListTest(Case):
    ROUTE = """
        export async function GET(req: Request, { params }) {
          const session = await auth();
          if (!session) return new Response("no", { status: 401 });
          %s
          const orders = await prisma.order.findMany({ where: { userId: %s } });
          return Response.json(orders);
        }
    """
    NAME = "app/api/orders/[userId]/route.ts"

    def test_the_orders_of_whoever_the_address_names(self):
        self.hit("PAH-W002", {self.NAME: self.ROUTE % ("", "params.userId")})
        self.clean("PAH-W002", {self.NAME: self.ROUTE % ("", "session.user.id")})
        self.clean("PAH-W002", {self.NAME: self.ROUTE % ('if (params.userId !== session.user.id) return new Response("no", { status: 403 });', "params.userId")})

    def test_what_everybody_may_read(self):
        self.clean("PAH-W002", {"app/api/articles/[userId]/route.ts": (self.ROUTE % ("", "params.userId")).replace("order", "article")})

    def test_python(self):
        code = """
            from flask import Blueprint, jsonify
            @bp.route("/invoices/<user_id>")
            @login_required
            def invoices(user_id):
                %s
                return jsonify([i.to_dict() for i in Invoice.query.filter_by(user_id=user_id)])
        """
        self.hit("PAH-W002", {"shop/invoices.py": code % "limit = 20"})
        self.clean("PAH-W002", {"shop/invoices.py": code % "abort(403) if user_id != current_user.id else None"})


class ToolTest(Case):
    CHAT = """
        import { tool, streamText } from "ai";
        export async function POST(req: Request) {
          const session = await auth();
          const { messages } = await req.json();
          return streamText({ model, messages, tools: {
            orders: tool({
              description: "The orders of a customer",
              inputSchema: z.object({ %s }),
              execute: async ({ %s }) => prisma.order.findMany({ where: { userId: %s } }),
            }),
          } }).toDataStreamResponse();
        }
    """

    def test_a_tool_that_believes_who_the_model_says_is_asking(self):
        self.hit("PAH-W005", {"app/api/chat/route.ts": self.CHAT % ("userId: z.string()", "userId", "userId")})
        self.clean("PAH-W005", {"app/api/chat/route.ts": self.CHAT % ("month: z.string()", "month", "session.user.id")})

    def test_python(self):
        code = """
            from langchain.agents import Tool
            def get_orders(%s):
                db = OrdersDb()
                return db.get_user_orders(%s)
            orders = Tool(name="GetOrders", func=get_orders, description="orders of the customer")
        """
        self.hit("PAH-W005", {"tools.py": code % ("user_id: str", "user_id")})
        self.clean("PAH-W005", {"tools.py": code % ("month: str", "current_user().id")})


class DjangoTest(Case):
    FORM = """
        from django import forms
        from django.contrib.auth.models import User
        class UserForm(forms.ModelForm):
            class Meta:
                model = User
                %s
    """
    VIEW = """
        from django.shortcuts import render
        from .forms import UserForm
        def register(request):
            form = UserForm(request.POST)
            form.save()
            return render(request, "done.html")
    """

    def test_a_form_that_leaves_out_too_little(self):
        self.hit("PAH-W006", {"shop/forms.py": self.FORM % 'exclude = ["groups", "last_login"]', "shop/views.py": self.VIEW}, "high")
        self.hit("PAH-W006", {"shop/forms.py": self.FORM % 'fields = "__all__"', "shop/views.py": self.VIEW}, "high")
        self.clean("PAH-W006", {"shop/forms.py": self.FORM % 'fields = ["username", "email"]', "shop/views.py": self.VIEW})
        self.clean("PAH-W006", {"shop/forms.py": self.FORM % 'exclude = ["groups", "is_superuser", "is_staff"]', "shop/views.py": self.VIEW})

    GROUPS = """
        from django.shortcuts import render
        def manage_groups(request):
            %s
            if request.method == "POST":
                user = User.objects.get(pk=request.POST["uid"])
                Group.objects.get(name=request.POST["level"]).user_set.add(user)
                return render(request, "groups.html")
            else:
                if request.user.has_perm("auth.change_group"):
                    return render(request, "groups.html")
    """

    def test_a_right_that_is_only_asked_for_when_the_form_is_shown(self):
        self.hit("PAH-W003", {"shop/views.py": self.GROUPS % "users = User.objects.all()"}, "high")
        self.clean("PAH-W003", {"shop/views.py": self.GROUPS % 'if not request.user.has_perm("auth.change_group"): raise PermissionDenied'})


class PageTest(Case):
    def test_a_value_inside_a_script(self):
        page = "<html><body><script>\nvar number = <%= n %>;\n</script></body></html>\n"
        route = 'app.get("/x", (req, res) => { res.render("x", { n: %s }); });\n'
        self.hit("PAH-W001", {"views/x.ejs": page, "app.js": route % "req.query.n"}, "high")
        self.clean("PAH-W001", {"views/x.ejs": page, "app.js": route % "Number(req.query.n)"})
        self.clean("PAH-W001", {"views/x.ejs": page.replace("<script>", "<p>").replace("</script>", "</p>"), "app.js": route % "req.query.n"})

    LOGIN = """
        export default function Login() {
          const params = new URLSearchParams(window.location.search);
          const next = params.get("next") || "/";
          const done = () => { %s };
          return <button onClick={done}>go on</button>;
        }
    """

    def test_an_address_out_of_the_link(self):
        self.hit("PAH-W001", {"src/pages/Login.tsx": self.LOGIN % "window.location.href = next;"})
        self.clean("PAH-W001", {"src/pages/Login.tsx": self.LOGIN % 'window.location.href = next.startsWith("/") && !next.startsWith("//") ? next : "/";'})
        self.clean("PAH-W001", {"src/pages/Login.tsx": self.LOGIN % "navigate(next);"})

    def test_an_address_out_of_a_profile(self):
        page = "export const Card = ({ user }) => <a href={%s}>website</a>;\n"
        react = '{"dependencies": {"react": "^%s.0.0"}}'
        self.hit("PAH-W001", {"src/Card.tsx": page % "user.website", "package.json": react % "18"})
        self.clean("PAH-W001", {"src/Card.tsx": page % "user.website", "package.json": react % "19"})  # it refuses javascript: itself
        self.clean("PAH-W001", {"src/Card.tsx": page % "safeUrl(user.website)", "package.json": react % "18"})

    def test_a_script_of_the_page_itself(self):
        page = "export const Lang = ({ locale, about }) => <script dangerouslySetInnerHTML={{ __html: `document.documentElement.lang=${JSON.stringify(%s)}` }} />;\n"
        self.clean("PAH-W001", {"src/Lang.tsx": page % "locale"})
        self.hit("PAH-W001", {"src/Lang.tsx": page % "about"})

    def test_a_drawing_made_from_words(self):
        page = "export const Code = ({ address, about }) => <div dangerouslySetInnerHTML={{ __html: %s }} />;\n"
        self.clean("PAH-W001", {"src/Code.tsx": page % "renderSVG(address)"})
        self.hit("PAH-W001", {"src/Code.tsx": page % "about"})


class AddressTest(Case):
    def test_a_host_the_program_writes_down(self):
        code = """
            export async function GET(req: Request) {
              const host = new URL(req.url).searchParams.get("host");
              const sources = [%s];
              for (const src of sources) {
                const res = await fetch(src);
                if (res.ok) return res;
              }
            }
        """
        self.clean("PAH-W015", {"app/api/icon/route.ts": code % "`https://icons.example.com/${host}.ico`, `https://pictures.example.com/s?d=${host}`"})
        self.hit("PAH-W015", {"app/api/icon/route.ts": code % "`https://${host}/favicon.ico`"})

    def test_a_host_that_is_kept_under_a_name(self):
        code = """
            import { ICON_URL } from "@/lib/constants";
            export async function GET(req: Request) {
              const host = new URL(req.url).searchParams.get("host");
              const address = %s;
              return fetch(address);
            }
        """
        self.clean("PAH-W015", {"app/api/icon/route.ts": code % "`${ICON_URL}${host}`"})
        self.hit("PAH-W015", {"app/api/icon/route.ts": code % "`${host}${ICON_URL}`"})

    def test_one_part_of_an_object_that_is_taken_apart(self):
        lib = """
            export async function begin(options) {
              const { client, returnTo } = options;
              const known = await fetch(client.wellKnownUrl);
              return { known: await known.json(), returnTo };
            }
        """
        route = """
            import { begin } from "@/lib/begin";
            export async function POST(req: Request) {
              const body = await req.json();
              return Response.json(await begin({ client: %s, returnTo: body.returnTo }));
            }
        """
        self.clean("PAH-W015", {"lib/begin.ts": lib, "app/api/sign-in/route.ts": route % "GoogleClient"})
        self.hit("PAH-W015", {"lib/begin.ts": lib, "app/api/sign-in/route.ts": route % "body.client"})


if __name__ == "__main__":
    unittest.main()
