#import <AppKit/AppKit.h>
#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <dispatch/dispatch.h>
#import <unistd.h>

// Returns:
//   0  -> verified (Touch ID / Apple Watch / Mac login password)
//   2  -> user cancelled
//   -1  -> device owner authentication unavailable
//   1  -> authentication failed
int siphon_macos_biometric_verify(const char *reason_utf8) {
    @autoreleasepool {
        LAContext *ctx = [[LAContext alloc] init];
        NSError *canErr = nil;
        LAPolicy policy = LAPolicyDeviceOwnerAuthentication;
        if (![ctx canEvaluatePolicy:policy error:&canErr]) {
            return -1;
        }
        NSString *reason = reason_utf8
            ? [NSString stringWithUTF8String:reason_utf8]
            : @"解锁 Siphon 保险库";
        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        __block int result = 1;
        [ctx evaluatePolicy:policy
            localizedReason:reason
                      reply:^(BOOL success, NSError * _Nullable error) {
            if (success) {
                result = 0;
            } else if (error && (error.code == LAErrorUserCancel ||
                                 error.code == LAErrorSystemCancel ||
                                 error.code == LAErrorAppCancel)) {
                result = 2;
            } else {
                result = 1;
            }
            dispatch_semaphore_signal(sem);
        }];
        dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
        return result;
    }
}

// Capture PID of the frontmost app before showing the approval popup (0 if already Siphon).
int siphon_macos_frontmost_pid(void) {
    @autoreleasepool {
        NSRunningApplication *front = [[NSWorkspace sharedWorkspace] frontmostApplication];
        if (!front) return 0;
        pid_t pid = front.processIdentifier;
        return (pid == getpid()) ? 0 : (int)pid;
    }
}

// Style the approval NSWindow as a clean native macOS rounded sheet without traffic-light buttons,
// floating over the user's current Space / fullscreen app without switching Spaces.
void siphon_macos_style_approval_window(void *ns_window_ptr) {
    if (!ns_window_ptr) return;
    @autoreleasepool {
        NSWindow *win = (__bridge NSWindow *)ns_window_ptr;
        NSButton *closeBtn = [win standardWindowButton:NSWindowCloseButton];
        NSButton *miniBtn = [win standardWindowButton:NSWindowMiniaturizeButton];
        NSButton *zoomBtn = [win standardWindowButton:NSWindowZoomButton];
        if (closeBtn) closeBtn.hidden = YES;
        if (miniBtn) miniBtn.hidden = YES;
        if (zoomBtn) zoomBtn.hidden = YES;
        [win setHasShadow:YES];
        [win setCollectionBehavior:(NSWindowCollectionBehaviorCanJoinAllSpaces |
                                    NSWindowCollectionBehaviorFullScreenAuxiliary)];
    }
}

// After closing the approval window, restore focus to the previously active application
// and optionally hide Siphon's activation so the hidden/background main window never pops up.
void siphon_macos_restore_focus(int prev_pid, int hide_app) {
    @autoreleasepool {
        if (hide_app != 0) {
            [[NSApplication sharedApplication] hide:nil];
        }
        if (prev_pid > 0) {
            NSRunningApplication *prev =
                [NSRunningApplication runningApplicationWithProcessIdentifier:(pid_t)prev_pid];
            if (prev && !prev.terminated) {
                #pragma clang diagnostic push
                #pragma clang diagnostic ignored "-Wdeprecated-declarations"
                [prev activateWithOptions:NSApplicationActivateIgnoringOtherApps];
                #pragma clang diagnostic pop
            }
        }
    }
}
