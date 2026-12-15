package com.finflow.core.audit;

import java.util.List;
import java.util.Locale;

/**
 * Module-owned audit coverage declaration discovered by {@link AuditCoverageRegistry}.
 * Consuming modules (such as Administration's audit viewer) read registered shadow metadata
 * from the registry rather than hardcoding another module's schema.
 */
public interface ModuleAuditCoverage {

    record AuditedTable(
            String module,
            String domainTable,
            String shadowTable,
            String entityKeyColumn,
            boolean jsonbDiff,
            boolean appendOnly
    ) {
        public AuditedTable {
            module = requireIdentifier(module, "module");
            domainTable = requireIdentifier(domainTable, "domainTable");
            shadowTable = requireIdentifier(shadowTable, "shadowTable");
            entityKeyColumn = requireIdentifier(entityKeyColumn, "entityKeyColumn");
            if (!shadowTable.toLowerCase(Locale.ROOT).endsWith("_aud")) {
                throw new IllegalArgumentException("Shadow table must end with _aud: " + shadowTable);
            }
        }

        private static String requireIdentifier(String value, String field) {
            if (value == null || value.isBlank()) {
                throw new IllegalArgumentException(field + " must not be blank");
            }
            return value;
        }
    }

    String moduleName();

    List<AuditedTable> tables();
}
