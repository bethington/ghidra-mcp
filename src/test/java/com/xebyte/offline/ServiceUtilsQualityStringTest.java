package com.xebyte.offline;

import com.xebyte.core.ServiceUtils;
import ghidra.program.model.data.DataType;
import ghidra.program.model.listing.Data;
import org.junit.Test;

import static org.junit.Assert.*;
import static org.mockito.Mockito.*;

/**
 * Offline coverage for {@link ServiceUtils#isQualityString(String, int)} and
 * {@link ServiceUtils#isStringData(Data)}.
 */
public class ServiceUtilsQualityStringTest {

    @Test
    public void defaultOverloadRequiresAtLeastFourChars() {
        assertFalse(ServiceUtils.isQualityString(null));
        assertFalse(ServiceUtils.isQualityString(""));
        assertFalse(ServiceUtils.isQualityString(" "));
        assertFalse(ServiceUtils.isQualityString("\n"));
        assertFalse(ServiceUtils.isQualityString("ok"));
        assertFalse(ServiceUtils.isQualityString("err"));
        assertTrue(ServiceUtils.isQualityString("abcd"));
    }

    @Test
    public void minLengthOneAllowsShortStringsIncludingSpaceAndNewline() {
        assertTrue(ServiceUtils.isQualityString(" ", 1));
        assertTrue(ServiceUtils.isQualityString("\n", 1));
        assertTrue(ServiceUtils.isQualityString("\r", 1));
        assertTrue(ServiceUtils.isQualityString("\t", 1));
        assertTrue(ServiceUtils.isQualityString("a", 1));
        assertTrue(ServiceUtils.isQualityString("%s", 1));
        assertTrue(ServiceUtils.isQualityString("err", 1));
        assertFalse(ServiceUtils.isQualityString("", 1));
        assertFalse(ServiceUtils.isQualityString("\u0001", 1));
        assertFalse(ServiceUtils.isQualityString(null, 1));
    }

    @Test
    public void minLengthZeroHandlesEmptyStringExplicitly() {
        assertTrue(ServiceUtils.isQualityString("", 0));
        assertTrue(ServiceUtils.isQualityString("a", 0));
        assertFalse(ServiceUtils.isQualityString(null, 0));
        assertFalse(ServiceUtils.isQualityString("\u0001", 0));
    }

    @Test
    public void printableRatioThresholdEnforcesEightyPercent() {
        // 3/4 = 0.75 < 0.80 -> fail
        assertFalse(ServiceUtils.isQualityString("abc\u0001", 1));
        // 4/5 = 0.80 >= 0.80 -> pass
        assertTrue(ServiceUtils.isQualityString("abcd\u0001", 1));
        // 1/2 = 0.50 < 0.80 -> fail
        assertFalse(ServiceUtils.isQualityString("a\u0001", 1));
        // 2/2 = 1.00 >= 0.80 -> pass
        assertTrue(ServiceUtils.isQualityString("ok", 2));
    }

    @Test
    public void isStringDataHandlesNullDataAndNullDataType() {
        assertFalse(ServiceUtils.isStringData(null));

        Data nullTypeData = mock(Data.class);
        when(nullTypeData.getDataType()).thenReturn(null);
        assertFalse(ServiceUtils.isStringData(nullTypeData));

        Data nullNameData = mock(Data.class);
        DataType nullNameDt = mock(DataType.class);
        when(nullNameData.getDataType()).thenReturn(nullNameDt);
        when(nullNameDt.getName()).thenReturn(null);
        assertFalse(ServiceUtils.isStringData(nullNameData));

        Data stringData = mock(Data.class);
        DataType strDt = mock(DataType.class);
        when(stringData.getDataType()).thenReturn(strDt);
        when(strDt.getName()).thenReturn("TerminatedCString");
        assertTrue(ServiceUtils.isStringData(stringData));

        Data unicodeData = mock(Data.class);
        DataType unicodeDt = mock(DataType.class);
        when(unicodeData.getDataType()).thenReturn(unicodeDt);
        when(unicodeDt.getName()).thenReturn("unicode");
        assertTrue(ServiceUtils.isStringData(unicodeData));

        Data intData = mock(Data.class);
        DataType intDt = mock(DataType.class);
        when(intData.getDataType()).thenReturn(intDt);
        when(intDt.getName()).thenReturn("dword");
        assertFalse(ServiceUtils.isStringData(intData));
    }
}
