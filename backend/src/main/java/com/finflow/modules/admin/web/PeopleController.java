package com.finflow.modules.admin.web;

import com.finflow.modules.admin.generated.api.PeopleApi;
import com.finflow.modules.admin.generated.dto.AccountDetail;
import com.finflow.modules.admin.generated.dto.AccountPage;
import com.finflow.modules.admin.generated.dto.DeletionConfirmation;
import com.finflow.modules.admin.generated.dto.DirectorySearch;
import com.finflow.modules.admin.generated.dto.ExpectedRevision;
import com.finflow.modules.admin.people.AccountManagementService;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class PeopleController implements PeopleApi {

    private final AccountManagementService accounts;

    public PeopleController(AccountManagementService accounts) {
        this.accounts = accounts;
    }

    @Override
    @PreAuthorize("@rbacPrivileges.allows(authentication, 'ADMIN:ACCOUNT_READ')")
    public ResponseEntity<AccountPage> searchManagedAccounts(DirectorySearch directorySearch) {
        return noStore(accounts.search(directorySearch));
    }

    @Override
    @PreAuthorize("@rbacPrivileges.allows(authentication, 'ADMIN:ACCOUNT_READ')")
    public ResponseEntity<AccountDetail> getManagedAccount(String accountRef) {
        return noStore(accounts.detail(accountRef));
    }

    @Override
    @PreAuthorize("@rbacPrivileges.allows(authentication, 'ADMIN:ACCOUNT_READ') and @rbacPrivileges.allows(authentication, 'ADMIN:ACCOUNT_SUSPEND')")
    public ResponseEntity<AccountDetail> suspendManagedAccount(String accountRef, ExpectedRevision expectedRevision) {
        return noStore(accounts.suspend(accountRef, expectedRevision.getExpectedRevision()));
    }

    @Override
    @PreAuthorize("@rbacPrivileges.allows(authentication, 'ADMIN:ACCOUNT_READ') and @rbacPrivileges.allows(authentication, 'ADMIN:ACCOUNT_REINSTATE')")
    public ResponseEntity<AccountDetail> reinstateManagedAccount(String accountRef, ExpectedRevision expectedRevision) {
        return noStore(accounts.reinstate(accountRef, expectedRevision.getExpectedRevision()));
    }

    @Override
    @PreAuthorize("@rbacPrivileges.allows(authentication, 'ADMIN:ACCOUNT_READ') and @rbacPrivileges.allows(authentication, 'ADMIN:ACCOUNT_DELETE')")
    public ResponseEntity<Void> confirmManagedAccountDeletion(String accountRef, DeletionConfirmation confirmation) {
        accounts.delete(accountRef, confirmation.getExpectedRevision(), confirmation.getConfirmed());
        return ResponseEntity.noContent().cacheControl(CacheControl.noStore()).build();
    }

    private static <T> ResponseEntity<T> noStore(T body) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body);
    }
}
