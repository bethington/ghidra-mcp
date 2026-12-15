package com.xebyte.offline;

import com.xebyte.core.AnnotationScanner;
import com.xebyte.core.EndpointDef;
import com.xebyte.core.ListingService;
import com.xebyte.core.ProgramProvider;
import com.xebyte.core.Response;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.ExternalLocation;
import ghidra.program.model.symbol.ExternalLocationIterator;
import ghidra.program.model.symbol.ExternalManager;
import junit.framework.TestCase;

import java.util.Iterator;
import java.util.List;
import java.util.Map;

import static org.mockito.Mockito.*;

/**
 * Coverage for ListingService (previously no behavioral tests). convert_number is a pure
 * utility (no program needed) and is exercised functionally. A missing program is the
 * scanner's to refuse ({@code EveryProgramToolRefusesWithoutAProgramTest}).
 */
public class ListingServiceValidationTest extends TestCase {

    private ListingService listing;

    @Override
    protected void setUp() {
        listing = new ListingService(ServiceFactory.stubProvider());
    }

    // --- convert_number: pure utility, works with no program ---

    @SuppressWarnings("unchecked")
    public void testConvertNumberDecimalProducesHex() {
        Response r = listing.convertNumber("255", 4);
        assertTrue(r instanceof Response.Ok);
        Map<String, Object> data = (Map<String, Object>) ((Response.Ok) r).data();
        assertEquals("0xFF", data.get("hexadecimal"));
    }

    @SuppressWarnings("unchecked")
    public void testConvertNumberHexInputAccepted() {
        Response r = listing.convertNumber("0x10", 4);
        assertTrue(r instanceof Response.Ok);
        Map<String, Object> data = (Map<String, Object>) ((Response.Ok) r).data();
        assertEquals("16", data.get("decimal_unsigned"));
    }

    public void testConvertNumberEmptyReports() {
        Response r = listing.convertNumber("", 4);
        assertTrue(r instanceof Response.Err);
        assertTrue(((Response.Err) r).message().contains("No number provided"));
    }

    @SuppressWarnings("unchecked")
    public void testConvertNumberNegativeIsTwosComplementAtSize() {
        Response r = listing.convertNumber("-8", 4);
        assertTrue(r instanceof Response.Ok);
        Map<String, Object> data = (Map<String, Object>) ((Response.Ok) r).data();
        assertEquals("0xFFFFFFF8", data.get("hexadecimal"));
        assertEquals("4294967288", data.get("decimal_unsigned"));
        assertEquals("-8", data.get("decimal_signed"));

        data = (Map<String, Object>) ((Response.Ok) listing.convertNumber("-0x10", 2)).data();
        assertEquals("0xFFF0", data.get("hexadecimal"));
        assertEquals("-16", data.get("decimal_signed"));

        data = (Map<String, Object>) ((Response.Ok) listing.convertNumber("-1", 8)).data();
        assertEquals("0xFFFFFFFFFFFFFFFF", data.get("hexadecimal"));
        assertEquals("-1", data.get("decimal_signed"));
    }

    public void testConvertNumberLoneMinusReports() {
        Response r = listing.convertNumber("-", 4);
        assertTrue(r instanceof Response.Err);
        assertTrue(((Response.Err) r).message().contains("Invalid number format"));
    }

    /** 16 bytes used to answer 0 for every input; 0 and -1 used to answer "Flags = '0'". */
    public void testConvertNumberRefusesSizesItCannotMask() {
        for (int size : new int[]{0, -1, 9, 16}) {
            Response r = listing.convertNumber("255", size);
            assertTrue("size " + size, r instanceof Response.Err);
            assertTrue("size " + size, ((Response.Err) r).message().contains("size must be between 1 and 8"));
        }
        assertTrue(listing.convertNumber("255", 3) instanceof Response.Ok);
    }

    @SuppressWarnings("unchecked")
    public void testExternalLocationsNullAddressViaKind() {
        Program program = mock(Program.class);
        ExternalManager extMgr = mock(ExternalManager.class);
        ExternalLocation loc = mock(ExternalLocation.class);
        ExternalLocationIterator iter = mock(ExternalLocationIterator.class);
        ProgramProvider provider = mock(ProgramProvider.class);

        when(program.getExternalManager()).thenReturn(extMgr);
        when(extMgr.getExternalLibraryNames()).thenReturn(new String[]{"liblog.so"});
        when(extMgr.getExternalLocations("liblog.so")).thenReturn(iter);
        when(iter.hasNext()).thenReturn(true, false);
        when(iter.next()).thenReturn(loc);
        when(loc.getLabel()).thenReturn("__android_log_write");
        when(loc.getAddress()).thenReturn(null);
        when(loc.getOriginalImportedName()).thenReturn("__android_log_write");

        ListingService svc = new ListingService(provider);
        Response r = svc.listProgramItems("external_locations", 0, 10, program);

        assertTrue(r instanceof Response.Ok);
        Map<String, Object> data = okData(r);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> items = (List<Map<String, Object>>) data.get("items");
        assertEquals(1, items.size());
        assertEquals("liblog.so", items.get(0).get("library"));
        assertEquals("__android_log_write", items.get(0).get("name"));
        assertTrue(items.get(0).containsKey("address"));
        assertNull(items.get(0).get("address"));
    }

    // --- list_strings: min_length filtering and validation ---

    @SuppressWarnings("unchecked")
    public void testListDefinedStringsDefaultMinLengthDropsShortStrings() {
        Program program = programWithDefinedData(List.of(
                mockData("1000", "TerminatedCString", "abcd"),
                mockData("1004", "TerminatedCString", "ok"),
                mockData("1008", "TerminatedCString", " "),
                mockData("100c", "TerminatedCString", "\n")
        ));

        Response r = listing.listDefinedStrings(0, 100, "", 4, program);
        Map<String, Object> data = okData(r);
        List<Map<String, Object>> strings = (List<Map<String, Object>>) data.get("strings");
        assertEquals(1, strings.size());
        assertEquals(Integer.valueOf(1), data.get("count"));
        assertEquals(Integer.valueOf(1), data.get("total"));
        assertEquals("abcd", strings.get(0).get("value"));
        assertEquals("1000", strings.get(0).get("address"));
        assertEquals(Integer.valueOf(4), strings.get(0).get("length"));
    }

    @SuppressWarnings("unchecked")
    public void testListDefinedStringsMinLengthOneIncludesShortSpaceAndNewline() {
        Program program = programWithDefinedData(List.of(
                mockData("1000", "TerminatedCString", "abcd"),
                mockData("1004", "TerminatedCString", "ok"),
                mockData("1008", "TerminatedCString", " "),
                mockData("100c", "TerminatedCString", "\n"),
                mockData("1010", "TerminatedCString", "\u0001"),
                mockData("1014", "dword", "1234")
        ));

        Response r = listing.listDefinedStrings(0, 100, "", 1, program);
        Map<String, Object> data = okData(r);
        List<Map<String, Object>> strings = (List<Map<String, Object>>) data.get("strings");
        assertEquals(4, strings.size());
        assertEquals(Integer.valueOf(4), data.get("count"));
        assertEquals(Integer.valueOf(4), data.get("total"));
        assertEquals("abcd", strings.get(0).get("value"));
        assertEquals("ok", strings.get(1).get("value"));
        assertEquals(" ", strings.get(2).get("value"));
        assertEquals("\n", strings.get(3).get("value"));
        assertEquals(Integer.valueOf(1), strings.get(2).get("length"));
        assertEquals(Integer.valueOf(1), strings.get(3).get("length"));
    }

    @SuppressWarnings("unchecked")
    public void testListDefinedStringsMinLengthZeroIncludesEmptyString() {
        Program program = programWithDefinedData(List.of(
                mockData("1000", "TerminatedCString", ""),
                mockData("1004", "TerminatedCString", "a")
        ));

        Response r = listing.listDefinedStrings(0, 100, "", 0, program);
        Map<String, Object> data = okData(r);
        List<Map<String, Object>> strings = (List<Map<String, Object>>) data.get("strings");
        assertEquals(2, strings.size());
        assertEquals("", strings.get(0).get("value"));
        assertEquals(Integer.valueOf(0), strings.get(0).get("length"));
        assertEquals("a", strings.get(1).get("value"));
    }

    public void testListDefinedStringsNegativeMinLengthReturnsError() {
        Program program = mock(Program.class);
        Response r = listing.listDefinedStrings(0, 100, "", -1, program);
        assertTrue(r instanceof Response.Err);
        assertTrue(((Response.Err) r).message().contains("min_length must be >= 0"));
        verifyNoInteractions(program);
    }

    @SuppressWarnings("unchecked")
    public void testListDefinedStringsDispatcherAppliesDefaultMinLength() throws Exception {
        Program program = programWithDefinedData(List.of(
                mockData("1000", "TerminatedCString", "x"),
                mockData("1004", "TerminatedCString", "abcd")
        ));
        when(program.getName()).thenReturn("sample.bin");

        ProgramProvider provider = mock(ProgramProvider.class);
        when(provider.getAllOpenPrograms()).thenReturn(new Program[] { program });
        when(provider.getCurrentProgram()).thenReturn(program);
        when(provider.getProgram("sample.bin")).thenReturn(program);

        AnnotationScanner scanner = new AnnotationScanner(
                provider,
                new NoopThreadingStrategy(),
                new ListingService(provider, new NoopThreadingStrategy()));
        EndpointDef endpoint = scanner.getEndpoints().stream()
                .filter(ep -> "/list_strings".equals(ep.path()))
                .findFirst()
                .orElseThrow();

        // Omitting min_length must apply @Param(defaultValue = "4") at the dispatcher boundary.
        Map<String, Object> defaultData = okData(endpoint.handler().handle(Map.of(), Map.of()));
        List<Map<String, Object>> defaultStrings = (List<Map<String, Object>>) defaultData.get("strings");
        assertEquals(Integer.valueOf(1), defaultData.get("count"));
        assertEquals(Integer.valueOf(1), defaultData.get("total"));
        assertEquals(1, defaultStrings.size());
        assertEquals("abcd", defaultStrings.get(0).get("value"));

        // Passing min_length=1 overrides the default and returns both strings.
        Map<String, Object> minOneData = okData(
                endpoint.handler().handle(Map.of("min_length", "1"), Map.of()));
        List<Map<String, Object>> minOneStrings = (List<Map<String, Object>>) minOneData.get("strings");
        assertEquals(Integer.valueOf(2), minOneData.get("count"));
        assertEquals(Integer.valueOf(2), minOneData.get("total"));
        assertEquals(2, minOneStrings.size());
        assertEquals("x", minOneStrings.get(0).get("value"));
        assertEquals("abcd", minOneStrings.get(1).get("value"));
    }

    private static Program programWithDefinedData(List<Data> items) {
        Program program = mock(Program.class);
        Listing ghidraListing = mock(Listing.class);
        when(program.getListing()).thenReturn(ghidraListing);
        when(ghidraListing.getDefinedData(true)).thenAnswer(inv -> dataIterator(items));
        return program;
    }

    private static DataIterator dataIterator(List<Data> items) {
        DataIterator it = mock(DataIterator.class);
        Iterator<Data> inner = items.iterator();
        when(it.hasNext()).thenAnswer(inv -> inner.hasNext());
        when(it.next()).thenAnswer(inv -> inner.next());
        return it;
    }

    private static Data mockData(String addressHex, String typeName, Object value) {
        Data data = mock(Data.class);
        DataType dt = mock(DataType.class);
        Address addr = mock(Address.class);
        when(data.getDataType()).thenReturn(dt);
        when(dt.getName()).thenReturn(typeName);
        when(data.getValue()).thenReturn(value);
        when(data.getAddress()).thenReturn(addr);
        when(addr.toString(false)).thenReturn(addressHex);
        return data;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> okData(Response r) {
        assertTrue(r instanceof Response.Ok);
        return (Map<String, Object>) ((Response.Ok) r).data();
    }
}
