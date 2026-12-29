from django.contrib.contenttypes.models import ContentType
from django.db import connection
from django.db.models.signals import m2m_changed
from django.test import TestCase, override_settings
from django.test.utils import CaptureQueriesContext

from auditlog.context import disable_auditlog
from auditlog.models import LogEntry
from auditlog.registry import AuditlogModelRegistry
from auditlog_tests.models import Catalogue, Product, SimpleModel


class ManyToManyLoadingTest(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.catalogue = Catalogue.objects.create()
        cls.tag = SimpleModel.objects.create(text="Tag")
        cls.products = [
            Product.objects.create(label=SimpleModel.objects.create(text="Item %s" % i))
            for i in range(4)
        ]

    def setUp(self):
        self.registry = AuditlogModelRegistry(create=False, update=False, delete=False)
        self.addCleanup(self.registry.unregister, Catalogue)
        self.addCleanup(self.registry.unregister, Product)

    def register(self):
        self.registry.register(Catalogue, m2m_fields={"products"})
        self.registry.register(
            Product,
            m2m_fields={"tags"},
            m2m_select_related=("label",),
            m2m_only=("label__text",),
        )

    def test_loading_follows_the_changed_model_in_both_directions(self):
        self.register()
        for owner, field in ((self.catalogue, "products"), (self.tag, "tags")):
            with self.subTest(field=field):
                content_type = ContentType.objects.get_for_model(owner)
                counts = []
                for batch in (self.products[:1], self.products[1:]):
                    with CaptureQueriesContext(connection) as queries:
                        owner.products.add(*batch)
                        owner.products.remove(*batch)
                        with disable_auditlog():
                            owner.products.add(*batch)
                        owner.products.clear()
                    counts.append(len(queries))
                    entries = LogEntry.objects.filter(
                        content_type=content_type,
                        object_id=owner.pk,
                        action=LogEntry.Action.UPDATE,
                    ).order_by("pk")
                    self.assertEqual(entries.count(), 3 * len(counts))
                    self.assertEqual(
                        [entry.changes for entry in list(entries)[-3:]],
                        [
                            {
                                field: {
                                    "type": "m2m",
                                    "operation": op,
                                    "objects": [str(p) for p in batch],
                                }
                            }
                            for op in ("add", "delete", "delete")
                        ],
                    )
                self.assertEqual(counts[0], counts[1])

    def test_forward_changes_do_not_apply_product_fields_to_tags(self):
        self.register()
        product = self.products[0]
        product.tags.add(self.tag)
        self.assertEqual(
            LogEntry.objects.get_for_object(product).get().changes,
            {"tags": {"type": "m2m", "operation": "add", "objects": ["Tag"]}},
        )

    def test_unregister_disconnects_the_receivers(self):
        self.register()
        self.registry.unregister(Catalogue)
        self.registry.unregister(Product)
        self.assertFalse(m2m_changed.has_listeners(Catalogue.products.through))
        self.assertFalse(m2m_changed.has_listeners(Product.tags.through))

    @override_settings(AUDITLOG_DISABLE_AUDITLOG=True)
    def test_disabled_registry_leaves_the_fast_add_path_available(self):
        self.register()
        self.assertFalse(m2m_changed.has_listeners(Catalogue.products.through))
        self.assertFalse(m2m_changed.has_listeners(Product.tags.through))
