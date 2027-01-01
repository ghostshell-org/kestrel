use crate::bindings::{
    g_object_unref, gpointer, resin_interceptor_begin_transaction, resin_interceptor_end_transaction,
    resin_interceptor_obtain, ResinInterceptor,
};
use core::ptr;
use core::sync::atomic::{AtomicPtr, Ordering};

pub(crate) struct Instrumentation {
    interceptor: AtomicPtr<ResinInterceptor>,
}

impl Instrumentation {
    pub(crate) const fn new() -> Self {
        Self { interceptor: AtomicPtr::new(ptr::null_mut()) }
    }

    pub(crate) fn apply<R>(&self, changes: impl FnOnce(*mut ResinInterceptor) -> R) -> R {
        let interceptor = self.held();
        unsafe { resin_interceptor_begin_transaction(interceptor) };
        let result = changes(interceptor);
        unsafe { resin_interceptor_end_transaction(interceptor) };
        result
    }

    pub(crate) fn revert(&self, changes: impl FnOnce(*mut ResinInterceptor)) {
        let interceptor = self.interceptor.swap(ptr::null_mut(), Ordering::AcqRel);
        if interceptor.is_null() {
            return;
        }
        unsafe { resin_interceptor_begin_transaction(interceptor) };
        changes(interceptor);
        unsafe {
            resin_interceptor_end_transaction(interceptor);
            g_object_unref(interceptor as gpointer);
        }
    }

    fn held(&self) -> *mut ResinInterceptor {
        let held = self.interceptor.load(Ordering::Acquire);
        if !held.is_null() {
            return held;
        }
        let obtained = unsafe { resin_interceptor_obtain() };
        self.interceptor.store(obtained, Ordering::Release);
        obtained
    }
}
