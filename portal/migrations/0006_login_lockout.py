from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("portal", "0005_modulestate_presentation")]
    operations = [
        migrations.AddField("userprofile", "failed_logins", models.PositiveSmallIntegerField(default=0)),
        migrations.AddField("userprofile", "locked_at", models.DateTimeField(blank=True, null=True)),
        migrations.CreateModel(
            name="LoginFailure",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("ip_address", models.GenericIPAddressField()),
                ("created_at", models.DateTimeField(auto_now_add=True, db_index=True)),
            ],
            options={"indexes": [models.Index(fields=["ip_address", "created_at"], name="portal_logi_ip_addr_4bcc12_idx")]},
        ),
    ]
