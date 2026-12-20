from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("portal", "0004_auditevent_module")]
    operations = [
        migrations.AddField("modulestate", "display_name", models.CharField(blank=True, max_length=40)),
        migrations.AddField("modulestate", "image_data", models.BinaryField(blank=True, editable=False, null=True)),
        migrations.AddField("modulestate", "image_updated_at", models.DateTimeField(blank=True, null=True)),
        migrations.AddField("modulestate", "position", models.PositiveIntegerField(blank=True, null=True)),
    ]
