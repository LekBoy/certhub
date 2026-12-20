from django.db import migrations, models

PREFIXES = {
    "certificate_": "certhub", "inventory_": "certhub", "token_": "certhub", "settings_": "certhub",
    "notifications_": "certhub",
}


def fill(apps, schema_editor):
    Event = apps.get_model("portal", "AuditEvent")
    for prefix, key in PREFIXES.items():
        Event.objects.filter(module="", action__startswith=prefix).update(module=key)
    Event.objects.filter(module="").update(module="admin")


class Migration(migrations.Migration):
    dependencies = [("portal", "0003_notificationsettings_alter_portalpermissions_options_and_more")]
    operations = [
        migrations.AddField("auditevent", "module", models.CharField(blank=True, db_index=True, max_length=64)),
        migrations.RunPython(fill, migrations.RunPython.noop),
    ]
