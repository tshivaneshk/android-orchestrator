package dev.starcy.probe;

import android.app.Activity;
import android.content.ContentResolver;
import android.content.ContentValues;
import android.content.Intent;
import android.database.Cursor;
import android.net.Uri;
import android.os.Bundle;
import android.os.ParcelFileDescriptor;
import android.util.Log;

import org.json.JSONArray;
import org.json.JSONObject;

/**
 * DET-03: Zero-permission probe Activity used to test exported components
 * (activities, services, receivers, deep links) and ContentProvider operations
 * (query, insert, update, delete, openFile, call) from a true third-party UID.
 */
public class ProbeActivity extends Activity {
    private static final String TAG = "ZeroPermProbe";

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Intent intent = getIntent();
        String kind = intent.getStringExtra("kind");
        String target = intent.getStringExtra("target");
        String[] paths = intent.getStringArrayExtra("paths");
        JSONArray results = new JSONArray();

        if ("provider".equals(kind) && target != null) {
            String[] probePaths = (paths != null && paths.length > 0) ? paths : new String[]{"/"};
            ContentResolver cr = getContentResolver();
            for (String p : probePaths) {
                Uri uri = Uri.parse("content://" + target + (p.startsWith("/") ? p : "/" + p));
                results.put(probeOp("query", uri, () -> {
                    try (Cursor c = cr.query(uri, null, null, null, null)) {
                        return c != null ? "ACCESSIBLE_ROWS_" + c.getCount() : "ACCESSIBLE_NULL_CURSOR";
                    }
                }));
                results.put(probeOp("insert", uri, () -> {
                    Uri out = cr.insert(uri, new ContentValues());
                    return out != null ? "ACCESSIBLE_INSERT" : "ACCESSIBLE_NULL_URI";
                }));
                results.put(probeOp("update", uri, () -> "ACCESSIBLE_UPDATED_" + cr.update(uri, new ContentValues(), null, null)));
                results.put(probeOp("delete", uri, () -> "ACCESSIBLE_DELETED_" + cr.delete(uri, null, null)));
                results.put(probeOp("openFile", uri, () -> {
                    try (ParcelFileDescriptor fd = cr.openFileDescriptor(uri, "r")) {
                        return fd != null ? "ACCESSIBLE_FD" : "ACCESSIBLE_NULL_FD";
                    }
                }));
                results.put(probeOp("call", uri, () -> {
                    Bundle res = cr.call(uri, "ping", null, null);
                    return res != null ? "ACCESSIBLE_CALL" : "ACCESSIBLE_NULL_CALL";
                }));
            }
        }

        Log.i(TAG, "@@PROBE@@" + results.toString());
        finish();
    }

    @FunctionalInterface
    interface Op {
        String run() throws Exception;
    }

    private JSONObject probeOp(String op, Uri uri, Op fn) {
        JSONObject obj = new JSONObject();
        try {
            obj.put("operation", op);
            obj.put("uri", uri.toString());
            obj.put("status", fn.run());
        } catch (SecurityException se) {
            try {
                obj.put("status", "DENIED_SECURITY_EXCEPTION");
                obj.put("detail", String.valueOf(se.getMessage()));
            } catch (Exception ignored) { }
        } catch (Throwable t) {
            try {
                obj.put("status", "ERROR");
                obj.put("detail", t.getClass().getSimpleName() + ": " + t.getMessage());
            } catch (Exception ignored) { }
        }
        return obj;
    }
}
