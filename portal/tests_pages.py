from django.test import TestCase

from .tests_modules import make_user


class ErrorPageTests(TestCase):
    def test_404_is_a_styled_page_for_logged_in_users(self):
        self.client.force_login(make_user("ana"))
        response = self.client.get("/nao-existe/")
        self.assertContains(response, "Página não encontrada", status_code=404)
        self.assertContains(response, "Voltar ao início", status_code=404)

    def test_404_works_without_login(self):
        response = self.client.get("/nao-existe/")
        self.assertContains(response, "Página não encontrada", status_code=404)

    def test_500_template_is_standalone(self):
        from django.template.loader import render_to_string

        html = render_to_string("500.html")
        self.assertIn("Ocorreu um erro", html)
